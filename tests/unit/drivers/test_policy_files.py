"""Matrix R of CL-08 §11.6, the reader ``PolicyDirectory``, and RP1 to RP4 on the checkout.

Rows R01 to R09 run in a ``tempfile.TemporaryDirectory()``, removed at the end; nothing is
ever written under ``policies/``. A denied permission or a failing read is simulated with
``unittest.mock.patch`` of the ``os`` the reader module uses, never with ``chmod``, so no
row depends on running as root. Every read that could block (a FIFO) runs in a daemon
thread joined with a five-second deadline; a missed deadline fails the test.

R10 and R11 run in a fresh interpreter (``-I -B``). RP1 to RP4 read the ``policies/`` of
the checkout these tests belong to, found from this file's path, never from the installed
package, which carries only ``src/``.

What RP2 and RP3 assume (owner lesson 1): RP2 holds D5 as confirmed by the owner on
2026-10-26, option A (only the V2 producer); another choice is a republication of
``policies/producers.json`` by the integrator, with RP2 changed with it. RP3 checks
the unit and soak admitted for the first HOM promotion window in #42.
"""
import ast
from datetime import timedelta
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest import mock

import distroless_factory
from distroless_factory.adapters import file_policies, policy_codec
from distroless_factory.adapters.file_policies import (
    MAX_POLICY_BYTES, POLICY_FILES, PRODUCERS_FILE, QUARANTINE_FILE, FilePolicies, PolicyFile, PolicySource,
)
from distroless_factory.adapters.policy_codec import PolicyConfigurationError, PolicyErrorCode
from distroless_factory.drivers import clock, policy_files
from distroless_factory.drivers.policy_files import PolicyDirectory
from distroless_factory.lifecycle.identity import ProducerIdentity, UnitId
from distroless_factory.lifecycle.model import Environment
from tests.architecture.test_domain_import import probe
from tests.unit.adapters.policy_sources import DEV_FILE, HOM_FILE, INITIAL_DOCUMENTS

C = PolicyErrorCode
CHECKOUT = Path(__file__).resolve().parents[3]
POLICIES = CHECKOUT / 'policies'
PACKAGE_PARENT = str(Path(distroless_factory.__file__).resolve().parents[1])
DEADLINE_SECONDS = 5
IO_CALLS = frozenset({'lstat', 'stat', 'open', 'fstat', 'read', 'close', 'listdir', 'scandir', 'write'})


class RecordingOs:
    """The ``os`` of the reader module, recording the I/O calls; ``overrides`` replace functions."""

    def __init__(self, **overrides):
        self.overrides, self.calls = overrides, []

    def __getattr__(self, name):
        target = self.overrides.get(name, getattr(os, name))
        if name not in IO_CALLS:
            return target

        def recorded(*args, **kwargs):
            self.calls.append((name, args))
            return target(*args, **kwargs)
        return recorded


def raising(error):
    def function(*args, **kwargs):
        raise error
    return function


def within_deadline(test, function):
    """``function()`` in a daemon thread; fails ``test`` if it does not end in time."""
    outcome = {}

    def target():
        try:
            outcome['value'] = function()
        except Exception as error:      # re-raised in the test thread
            outcome['error'] = error
    thread = threading.Thread(target=target, daemon=True)
    thread.start()
    thread.join(timeout=DEADLINE_SECONDS)
    test.assertFalse(thread.is_alive(), f'the read did not end within {DEADLINE_SECONDS} s')
    if 'error' in outcome:
        raise outcome['error']
    return outcome['value']


class TemporaryPolicies(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name)
        self.root = self.base / 'policies'
        (self.root / 'promotion').mkdir(parents=True)
        for name, content in INITIAL_DOCUMENTS.items():
            (self.root / name).write_bytes(content)
        self.reader = PolicyDirectory(self.root)

    def refused(self, function, code, name):
        with self.assertRaises(PolicyConfigurationError) as caught:
            within_deadline(self, function)
        error = caught.exception
        self.assertEqual((error.code, error.name, error.field), (code, name, ''), str(error))
        self.assertNotIn(str(self.base), error.detail)      # local paths stay in __cause__
        return error

    def patched(self, **overrides):
        recording = RecordingOs(**overrides)
        patcher = mock.patch.object(policy_files, 'os', recording)
        patcher.start()
        self.addCleanup(patcher.stop)
        return recording


class MatrixRTests(TemporaryPolicies):
    def test_r01_each_file_missing(self):
        for name in POLICY_FILES:
            with self.subTest(missing=name):
                self.setUp()
                (self.root / name).unlink()
                self.refused(lambda: self.reader.read(name), C.MISSING_FILE, name)
                self.refused(lambda: FilePolicies(self.reader), C.MISSING_FILE, name)

    def test_r02_promotion_directory_or_the_whole_root_missing(self):
        for name in (DEV_FILE, HOM_FILE):
            (self.root / name).unlink()
        (self.root / 'promotion').rmdir()
        self.refused(lambda: FilePolicies(self.reader), C.MISSING_FILE, DEV_FILE)
        self.refused(lambda: self.reader.read(HOM_FILE), C.MISSING_FILE, HOM_FILE)
        self.assertEqual(self.reader.read(PRODUCERS_FILE).content, INITIAL_DOCUMENTS[PRODUCERS_FILE])
        absent = PolicyDirectory(self.base / 'absent')
        self.refused(lambda: FilePolicies(absent), C.MISSING_FILE, DEV_FILE)
        self.refused(lambda: absent.read(QUARANTINE_FILE), C.MISSING_FILE, QUARANTINE_FILE)

    def test_r03_link_in_place_of_a_file(self):
        outside = self.base / 'outside.json'
        for name in (DEV_FILE, PRODUCERS_FILE):
            with self.subTest(file=name):
                outside.write_bytes(INITIAL_DOCUMENTS[name])
                (self.root / name).unlink()
                (self.root / name).symlink_to(outside)
                self.refused(lambda: self.reader.read(name), C.NOT_A_REGULAR_FILE, name)
                self.refused(lambda: FilePolicies(self.reader), C.NOT_A_REGULAR_FILE, name)
                (self.root / name).unlink()
                (self.root / name).write_bytes(INITIAL_DOCUMENTS[name])

    def test_r03_edge_dangling_link_is_not_a_missing_file(self):
        (self.root / QUARANTINE_FILE).unlink()
        (self.root / QUARANTINE_FILE).symlink_to(self.base / 'nowhere.json')
        self.refused(lambda: self.reader.read(QUARANTINE_FILE), C.NOT_A_REGULAR_FILE, QUARANTINE_FILE)

    def test_r03_promotion_directory_that_is_a_link_or_a_file(self):
        real = self.base / 'real-promotion'
        (self.root / 'promotion').rename(real)
        (self.root / 'promotion').symlink_to(real, target_is_directory=True)
        self.refused(lambda: FilePolicies(self.reader), C.NOT_A_REGULAR_FILE, DEV_FILE)
        self.refused(lambda: self.reader.read(HOM_FILE), C.NOT_A_REGULAR_FILE, HOM_FILE)
        (self.root / 'promotion').unlink()
        (self.root / 'promotion').write_bytes(b'{}')
        self.refused(lambda: self.reader.read(DEV_FILE), C.NOT_A_REGULAR_FILE, DEV_FILE)

    def test_r03_directory_in_place_of_a_file(self):
        for name in (HOM_FILE, PRODUCERS_FILE):
            with self.subTest(file=name):
                (self.root / name).unlink()
                (self.root / name).mkdir()
                self.refused(lambda: self.reader.read(name), C.NOT_A_REGULAR_FILE, name)
                (self.root / name).rmdir()
                (self.root / name).write_bytes(INITIAL_DOCUMENTS[name])

    def test_r03_fifo_never_blocks(self):
        (self.root / QUARANTINE_FILE).unlink()
        os.mkfifo(self.root / QUARANTINE_FILE)
        self.refused(lambda: self.reader.read(QUARANTINE_FILE), C.NOT_A_REGULAR_FILE, QUARANTINE_FILE)
        self.refused(lambda: FilePolicies(self.reader), C.NOT_A_REGULAR_FILE, QUARANTINE_FILE)

    def test_r03_edge_every_other_file_type_is_refused(self):
        real = os.lstat(self.root / PRODUCERS_FILE)
        for kind in (stat.S_IFSOCK, stat.S_IFCHR, stat.S_IFBLK, stat.S_IFIFO, stat.S_IFLNK, stat.S_IFDIR):
            with self.subTest(kind=kind):
                fake = SimpleNamespace(st_mode=kind | 0o644, st_size=real.st_size)
                recording = RecordingOs(lstat=lambda path: fake if Path(path).name == PRODUCERS_FILE
                                        else os.lstat(path))
                with mock.patch.object(policy_files, 'os', recording):
                    self.refused(lambda: self.reader.read(PRODUCERS_FILE), C.NOT_A_REGULAR_FILE, PRODUCERS_FILE)
                self.assertNotIn('open', [call[0] for call in recording.calls])

    def test_r03_edge_link_swapped_in_after_lstat(self):
        # Lesson 6: a legitimate-looking lstat followed by a link put in place before the open.
        regular = os.lstat(self.root / PRODUCERS_FILE)
        outside = self.base / 'outside.json'
        outside.write_bytes(INITIAL_DOCUMENTS[PRODUCERS_FILE])
        (self.root / PRODUCERS_FILE).unlink()
        (self.root / PRODUCERS_FILE).symlink_to(outside)
        self.patched(lstat=lambda path: regular if Path(path).name == PRODUCERS_FILE else os.lstat(path))
        error = self.refused(lambda: self.reader.read(PRODUCERS_FILE), C.UNREADABLE_FILE, PRODUCERS_FILE)
        self.assertIsInstance(error.__cause__, OSError)

    def test_r03_edge_fifo_swapped_in_after_lstat(self):
        regular = os.lstat(self.root / QUARANTINE_FILE)
        (self.root / QUARANTINE_FILE).unlink()
        os.mkfifo(self.root / QUARANTINE_FILE)
        recording = self.patched(lstat=lambda path: regular if Path(path).name == QUARANTINE_FILE
                                 else os.lstat(path))
        self.refused(lambda: self.reader.read(QUARANTINE_FILE), C.NOT_A_REGULAR_FILE, QUARANTINE_FILE)
        names = [call[0] for call in recording.calls]
        self.assertEqual(names[-3:], ['open', 'fstat', 'close'])     # opened without blocking, then closed

    def test_r04_denied_open_and_failing_read(self):
        denied = PermissionError(13, 'Permission denied')
        with mock.patch.object(policy_files, 'os', RecordingOs(open=raising(denied))):
            error = self.refused(lambda: self.reader.read(PRODUCERS_FILE), C.UNREADABLE_FILE, PRODUCERS_FILE)
        self.assertIs(error.__cause__, denied)
        failure = OSError(5, 'Input/output error')
        recording = RecordingOs(read=raising(failure))
        with mock.patch.object(policy_files, 'os', recording):
            error = self.refused(lambda: self.reader.read(DEV_FILE), C.UNREADABLE_FILE, DEV_FILE)
        self.assertIs(error.__cause__, failure)
        names = [call[0] for call in recording.calls]
        self.assertEqual((names.count('open'), names.count('close')), (1, 1))   # the descriptor is closed

    def test_r04_edge_other_system_errors_at_each_step(self):
        for step, name in (('lstat', DEV_FILE), ('lstat', QUARANTINE_FILE), ('fstat', HOM_FILE)):
            with self.subTest(step=step, file=name):
                failure = PermissionError(13, 'Permission denied')
                recording = RecordingOs(**{step: raising(failure)})
                with mock.patch.object(policy_files, 'os', recording):
                    error = self.refused(lambda: self.reader.read(name), C.UNREADABLE_FILE, name)
                self.assertIs(error.__cause__, failure)
                calls = [call[0] for call in recording.calls]
                self.assertEqual(calls.count('open'), calls.count('close'))
        failure = FileNotFoundError(2, 'No such file or directory')
        with mock.patch.object(policy_files, 'os', RecordingOs(open=raising(failure))):
            error = self.refused(lambda: self.reader.read(PRODUCERS_FILE), C.MISSING_FILE, PRODUCERS_FILE)
        self.assertIs(error.__cause__, failure)

    def test_r05_size_limit(self):
        (self.root / PRODUCERS_FILE).write_bytes(b'x' * (MAX_POLICY_BYTES + 1))
        self.refused(lambda: self.reader.read(PRODUCERS_FILE), C.FILE_TOO_LARGE, PRODUCERS_FILE)
        exact = b'y' * MAX_POLICY_BYTES
        (self.root / PRODUCERS_FILE).write_bytes(exact)
        policy_file = within_deadline(self, lambda: self.reader.read(PRODUCERS_FILE))
        self.assertEqual((len(policy_file.content), policy_file.content), (MAX_POLICY_BYTES, exact))

    def test_r05_edge_a_file_that_grows_after_fstat_is_read_up_to_the_limit_only(self):
        (self.root / PRODUCERS_FILE).write_bytes(b'x' * (3 * MAX_POLICY_BYTES))
        returned = []

        def small_fstat(descriptor):
            return SimpleNamespace(st_mode=os.fstat(descriptor).st_mode, st_size=10)

        def read(descriptor, size):
            chunk = os.read(descriptor, min(size, 4096))
            returned.append(len(chunk))
            return chunk
        self.patched(fstat=small_fstat, read=read)
        self.refused(lambda: self.reader.read(PRODUCERS_FILE), C.FILE_TOO_LARGE, PRODUCERS_FILE)
        self.assertEqual(sum(returned), MAX_POLICY_BYTES + 1)

    def test_r06_unknown_names_are_refused_before_any_io(self):
        recording = self.patched()
        for name in ('promotion/PROD.json', '../x', None, 'promotion/../producers.json', '/etc/hosts',
                     b'producers.json', 'PRODUCERS.json', 'promotion/dev.json', ''):
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    self.reader.read(name)
        self.assertEqual(recording.calls, [])

    def test_r07_relative_root_is_refused_without_io(self):
        recording = self.patched()
        for root in ('policies', Path('policies'), '', '.', './policies'):
            with self.subTest(root=root):
                with self.assertRaises(ValueError):
                    PolicyDirectory(root)
        for root in (None, 1, b'/policies'):
            with self.subTest(root=root):
                with self.assertRaises(TypeError):
                    PolicyDirectory(root)
        PolicyDirectory(self.base / 'never-created')                    # construction does no I/O
        self.assertEqual(recording.calls, [])

    def test_r08_content_and_digest_are_the_file_bytes(self):
        for name in POLICY_FILES:
            with self.subTest(file=name):
                policy_file = self.reader.read(name)
                content = (self.root / name).read_bytes()
                self.assertIsInstance(policy_file, PolicyFile)
                self.assertEqual((policy_file.name, policy_file.content), (name, content))
                self.assertEqual(policy_file.sha256, hashlib.sha256(content).hexdigest())
        self.assertIsInstance(self.reader, PolicySource)
        self.assertEqual(self.reader.root, self.root)

    def test_r08_edge_every_read_reads_the_disk_again(self):
        first = self.reader.read(HOM_FILE)
        (self.root / HOM_FILE).write_bytes(b'changed')
        self.assertEqual(self.reader.read(HOM_FILE).content, b'changed')
        self.assertNotEqual(first.content, b'changed')

    def test_r09_root_that_is_a_link_to_a_valid_directory(self):
        link = self.base / 'link-to-policies'
        link.symlink_to(self.root, target_is_directory=True)
        through_link = FilePolicies(PolicyDirectory(link))
        direct = FilePolicies(PolicyDirectory(self.root))
        self.assertEqual(through_link.provenance, direct.provenance)
        self.assertEqual(through_link.promotion(Environment.DEV), direct.promotion(Environment.DEV))


AUDIT_PROBE = r'''
import json, os, sys
sys.path.insert(0, sys.argv[1])
from distroless_factory.adapters.file_policies import FilePolicies
from distroless_factory.drivers.policy_files import PolicyDirectory
events = []

def hook(event, args):
    if event == 'open':
        path, mode, flags = args
        events.append(['open', path if isinstance(path, int) else os.fsdecode(path), mode, flags])
    elif event in ('os.listdir', 'os.scandir', 'os.remove', 'os.rename', 'os.mkdir', 'os.chmod'):
        events.append([event])

sys.addaudithook(hook)
policies = FilePolicies(PolicyDirectory(sys.argv[2]))
sys.stdout.write(json.dumps({'events': events, 'provenance': policies.provenance}))
'''
WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_TRUNC


class FreshInterpreterTests(TemporaryPolicies):
    def test_r10_four_read_only_opens_under_the_root_and_no_listing(self):
        result = subprocess.run([sys.executable, '-I', '-B', '-c', AUDIT_PROBE, PACKAGE_PARENT, str(self.root)],
                                capture_output=True, text=True, timeout=120, check=True)
        report = json.loads(result.stdout)
        events = report['events']
        under_root = [event for event in events if event[0] == 'open' and isinstance(event[1], str)
                      and event[1].startswith(str(self.root) + os.sep)]
        self.assertEqual([os.path.relpath(event[1], self.root) for event in under_root], list(POLICY_FILES))
        for event in under_root:
            self.assertIsNone(event[2])                                 # os.open, not the builtin
            self.assertEqual(event[3] & WRITE_FLAGS, 0)
            self.assertEqual(event[3] & os.O_NOFOLLOW, os.O_NOFOLLOW)
        for event in events:
            with self.subTest(event=event):
                self.assertEqual(event[0], 'open', 'no listing, removal, rename, mkdir or chmod')
                mode, flags = event[2], event[3]
                self.assertFalse((isinstance(mode, str) and any(c in mode for c in 'wax+'))
                                 or (mode is None and isinstance(flags, int) and flags & WRITE_FLAGS))
        self.assertEqual([name for name, _ in report['provenance']], list(POLICY_FILES))

    def test_r11_importing_the_two_drivers_has_no_external_effect_and_no_sdk(self):
        modules = ('distroless_factory.drivers.clock', 'distroless_factory.drivers.policy_files')
        report, package_parent = probe(*modules)
        self.assertEqual(report['effects'], [])
        self.assertTrue(report['origin'].startswith(package_parent), report['origin'])
        script = ('import json, sys; sys.path.insert(0, sys.argv[1]); '
                  'import distroless_factory.drivers.clock, distroless_factory.drivers.policy_files; '
                  "print(json.dumps(sorted(name for name in sys.modules if name.split('.')[0] in "
                  "('boto3', 'botocore', 'urllib3', 's3transfer') or name == 'distroless_factory.drivers.s3')))")
        result = subprocess.run([sys.executable, '-I', '-B', '-c', script, PACKAGE_PARENT],
                                capture_output=True, text=True, timeout=120, check=True)
        self.assertEqual(json.loads(result.stdout), [])


class CheckoutPoliciesTests(unittest.TestCase):
    """RP1 to RP4 over the policies/ of this checkout."""

    def test_rp1_the_checkout_policies_load(self):
        policies = FilePolicies(PolicyDirectory(POLICIES))
        self.assertEqual(policies.provenance, tuple(
            (name, hashlib.sha256((POLICIES / name).read_bytes()).hexdigest()) for name in POLICY_FILES))

    def test_rp2_only_the_v2_producer_is_accepted(self):
        producers = FilePolicies(PolicyDirectory(POLICIES)).accepted_producers()
        self.assertEqual(producers, (ProducerIdentity('alric-corp/alric-containers-image-base-v2', 1424800881,
                                                      178685987),))
        self.assertNotIn(1360616627, [producer.repository_id for producer in producers])

    def test_rp3_hom_covers_the_admitted_unit_with_no_soak(self):
        policy = FilePolicies(PolicyDirectory(POLICIES)).promotion(Environment.HOM)
        self.assertIs(policy.enabled, True)
        self.assertEqual(policy.units, (UnitId('dotnet10'), UnitId('nodejs24')))
        self.assertEqual(policy.soak, timedelta(0))

    def test_rp4_exactly_the_four_files_with_their_spelling(self):
        promotion = sorted(entry for entry in os.listdir(POLICIES / 'promotion') if entry.endswith('.json'))
        top = os.listdir(POLICIES)
        self.assertEqual(promotion, ['DEV.json', 'HOM.json'])
        self.assertEqual(sorted(entry for entry in top if entry.endswith('.json')),
                         ['producers.json', 'quarantine.json'])
        self.assertIn('promotion', top)


ALLOWED_HANDLERS = {
    # handler -> the only calls its try body may make (CL-08 §13, item 9)
    'ValueError': {'json.loads', 'date.fromisoformat'},
    'RecursionError': {'json.loads'},
    'UnicodeDecodeError': {'content.decode'},
    'IdentityError': {'UnitId', 'ProducerIdentity'},
    'OSError': {'os.lstat', 'os.open', 'os.fstat', 'os.read'},
    'FileNotFoundError': {'os.lstat', 'os.open'},
}
READER_OS = {'lstat', 'open', 'fstat', 'read', 'close', 'fspath', 'PathLike', 'O_RDONLY', 'O_NOFOLLOW',
             'O_NONBLOCK', 'O_CLOEXEC'}
PATH_IO = {'open', 'read_bytes', 'read_text', 'write_bytes', 'write_text', 'exists', 'is_file', 'is_dir',
           'stat', 'lstat', 'iterdir', 'glob', 'rglob', 'resolve', 'mkdir', 'unlink', 'rename', 'touch', 'chmod',
           'readlink', 'samefile', 'owner', 'group', 'walk', 'absolute', 'expanduser'}


def tree(module):
    return ast.parse(Path(module.__file__).read_text(encoding='utf-8'))


class StaticRulesTests(unittest.TestCase):
    """CL-08 §13, items 5 and 9, on the source of the four new modules."""

    def test_item_9_every_except_names_an_allowed_class_around_an_allowed_call(self):
        for module in (policy_codec, file_policies, policy_files, clock):
            for node in ast.walk(tree(module)):
                if not isinstance(node, ast.Try):
                    continue
                called = {ast.unparse(call.func) for statement in node.body for call in ast.walk(statement)
                          if isinstance(call, ast.Call)}
                for handler in node.handlers:
                    with self.subTest(module=module.__name__, line=handler.lineno):
                        self.assertIsNotNone(handler.type, 'bare except')
                        name = ast.unparse(handler.type)
                        self.assertIn(name, ALLOWED_HANDLERS)
                        self.assertLessEqual(called, ALLOWED_HANDLERS[name], name)

    def test_item_5_the_reader_uses_only_its_primitives(self):
        source = tree(policy_files)
        used = {node.attr for node in ast.walk(source) if isinstance(node, ast.Attribute)
                and isinstance(node.value, ast.Name) and node.value.id == 'os'}
        self.assertLessEqual(used, READER_OS)
        path_calls = {node.func.attr for node in ast.walk(source) if isinstance(node, ast.Call)
                      and isinstance(node.func, ast.Attribute)
                      and not (isinstance(node.func.value, ast.Name) and node.func.value.id == 'os')}
        self.assertEqual(path_calls & PATH_IO, set())
        self.assertEqual(policy_files._FLAGS, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)


if __name__ == '__main__':
    unittest.main()
