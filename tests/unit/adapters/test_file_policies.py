"""Matrix S of CL-08 §11.7: the snapshot of ``FilePolicies``, and the interfaces of §3.

Most rows run over ``MemoryPolicySource``. S04 also runs over ``PolicyDirectory`` in a
``tempfile.TemporaryDirectory()``, the only place these tests write, to show that files
changed or removed on disk after the construction change nothing.
"""
from dataclasses import FrozenInstanceError, fields, is_dataclass
from datetime import date, timedelta
import hashlib
import inspect
from pathlib import Path
import tempfile
import unittest

from distroless_factory.adapters import file_policies, policy_codec
from distroless_factory.adapters.file_policies import (
    MAX_POLICY_BYTES, POLICY_FILES, PRODUCERS_FILE, QUARANTINE_FILE, FilePolicies, PolicyFile, PolicySource,
    promotion_file,
)
from distroless_factory.adapters.policy_codec import (
    PolicyConfigurationError, PolicyErrorCode, QuarantineEntry, decode_producers, decode_promotion,
    decode_quarantine,
)
from distroless_factory.drivers.policy_files import PolicyDirectory
from distroless_factory.lifecycle.identity import IdentityError, ProducerIdentity, UnitId
from distroless_factory.lifecycle.model import Environment, PromotionPolicy
from distroless_factory.lifecycle.ports import PolicyProvider, PortError
from tests.unit.adapters.policy_sources import (
    DEV_DOCUMENT, DEV_FILE, HOM_FILE, INITIAL_DOCUMENTS, INITIAL_SHA256, QUARANTINE_DOCUMENT,
    MemoryPolicySource, dumps,
)

C = PolicyErrorCode
DEV, HOM = Environment.DEV, Environment.HOM
DIGEST_A, DIGEST_B = 'sha256:' + 'a' * 64, 'sha256:' + 'b' * 64


def with_quarantine(*digests):
    return {**INITIAL_DOCUMENTS, QUARANTINE_FILE: dumps({
        'policy': 'quarantine', 'schema_version': 1,
        'entries': [{'digest': digest, 'reason': 'test', 'author': 'owner', 'date': '2026-10-23'}
                    for digest in digests]})}


class FailingAfterConstruction(MemoryPolicySource):
    """A source that answers during the construction and fails on any later read."""

    armed = False

    def read(self, name):
        if self.armed:
            raise AssertionError(f'read {name!r} after the construction')
        return super().read(name)


class AnswersWith:
    """A source whose ``read`` returns a fixed value, valid or not."""

    def __init__(self, answer):
        self.answer, self.reads = answer, []

    def read(self, name):
        self.reads.append(name)
        return self.answer(name)


def snapshot_values(policies):
    return (policies.promotion(DEV), policies.promotion(HOM), policies.accepted_producers(),
            policies.quarantined(), policies.quarantine_entries, policies.provenance)


class InterfaceTests(unittest.TestCase):
    """The signatures and names of CL-08 §3 (§13, item 2)."""

    def assertParameters(self, function, expected):
        parameters = inspect.signature(function).parameters.values()
        self.assertEqual([(item.name, item.kind, item.default) for item in parameters], expected)

    def test_signatures_of_the_codec_and_the_snapshot(self):
        P, E = inspect.Parameter.POSITIONAL_OR_KEYWORD, inspect.Parameter.empty
        self.assertParameters(decode_promotion, [('name', P, E), ('environment', P, E), ('content', P, E)])
        self.assertParameters(decode_producers, [('name', P, E), ('content', P, E)])
        self.assertParameters(decode_quarantine, [('name', P, E), ('content', P, E)])
        self.assertParameters(PolicyConfigurationError.__init__,
                              [('self', P, E), ('code', P, E), ('name', P, E), ('detail', P, E), ('field', P, '')])
        self.assertParameters(promotion_file, [('environment', P, E)])
        self.assertParameters(FilePolicies.__init__, [('self', P, E), ('source', P, E)])
        self.assertParameters(FilePolicies.promotion, [('self', P, E), ('environment', P, E)])
        self.assertParameters(FilePolicies.accepted_producers, [('self', P, E)])
        self.assertParameters(FilePolicies.quarantined, [('self', P, E)])
        self.assertParameters(PolicySource.read, [('self', P, E), ('name', P, E)])
        for prop in ('quarantine_entries', 'provenance'):
            with self.subTest(property=prop):
                self.assertIsInstance(inspect.getattr_static(FilePolicies, prop), property)
                self.assertIsNone(inspect.getattr_static(FilePolicies, prop).fset)
        returns = {decode_promotion: PromotionPolicy, decode_producers: tuple[ProducerIdentity, ...],
                   decode_quarantine: tuple[QuarantineEntry, ...], promotion_file: str,
                   FilePolicies.promotion: PromotionPolicy,
                   FilePolicies.accepted_producers: tuple[ProducerIdentity, ...],
                   FilePolicies.quarantined: frozenset[str], PolicySource.read: PolicyFile}
        for function, expected in returns.items():
            with self.subTest(function=function.__qualname__):
                self.assertEqual(inspect.signature(function, eval_str=True).return_annotation, expected)

    def test_names_and_constants(self):
        self.assertEqual((PRODUCERS_FILE, QUARANTINE_FILE, MAX_POLICY_BYTES),
                         ('producers.json', 'quarantine.json', 1_048_576))
        self.assertEqual(POLICY_FILES, ('promotion/DEV.json', 'promotion/HOM.json', 'producers.json',
                                        'quarantine.json'))
        self.assertEqual(POLICY_FILES, tuple(promotion_file(environment) for environment in Environment)
                         + (PRODUCERS_FILE, QUARANTINE_FILE))
        for value in ('DEV', None, 'HOM'):
            with self.subTest(value=value):
                with self.assertRaises(TypeError):
                    promotion_file(value)

    def test_records_are_frozen_dataclasses_with_the_contract_fields(self):
        for record, names in ((PolicyFile, ['name', 'content', 'sha256']),
                              (QuarantineEntry, ['digest', 'reason', 'author', 'date'])):
            with self.subTest(record=record.__name__):
                self.assertTrue(is_dataclass(record))
                self.assertEqual([item.name for item in fields(record)], names)
        policy_file = PolicyFile(DEV_FILE, b'x', hashlib.sha256(b'x').hexdigest())
        with self.assertRaises(FrozenInstanceError):
            policy_file.content = b'y'
        entry = QuarantineEntry(DIGEST_A, 'r', 'a', date(2026, 10, 23))
        with self.assertRaises(FrozenInstanceError):
            entry.digest = DIGEST_B

    def test_no_class_inherits_from_the_ports(self):
        self.assertEqual(FilePolicies.__mro__, (FilePolicies, object))
        self.assertTrue(issubclass(PolicyConfigurationError, Exception))


class MatrixSTests(unittest.TestCase):
    def build(self, documents=INITIAL_DOCUMENTS):
        source = MemoryPolicySource(documents)
        return FilePolicies(source), source

    def test_s01_structural_conformance_and_types(self):
        policies, _ = self.build()
        self.assertIsInstance(policies, PolicyProvider)
        for environment in Environment:
            self.assertIsInstance(policies.promotion(environment), PromotionPolicy)
        producers = policies.accepted_producers()
        self.assertIs(type(producers), tuple)
        self.assertTrue(producers and all(isinstance(item, ProducerIdentity) for item in producers))
        quarantined = FilePolicies(MemoryPolicySource(with_quarantine(DIGEST_A))).quarantined()
        self.assertIs(type(quarantined), frozenset)
        self.assertTrue(all(type(item) is str for item in quarantined))

    def test_s02_each_name_read_once_in_order_during_construction(self):
        _, source = self.build()
        self.assertEqual(source.reads, list(POLICY_FILES))

    def test_s03_the_first_error_ends_the_construction(self):
        for index, name in enumerate(POLICY_FILES):
            with self.subTest(invalid=name):
                source = MemoryPolicySource({**INITIAL_DOCUMENTS, name: b'{'})
                with self.assertRaises(PolicyConfigurationError) as caught:
                    FilePolicies(source)
                self.assertEqual((caught.exception.code, caught.exception.name), (C.INVALID_JSON, name))
                self.assertEqual(source.reads, list(POLICY_FILES[:index + 1]))
        with self.subTest(missing=DEV_FILE):
            source = MemoryPolicySource({name: content for name, content in INITIAL_DOCUMENTS.items()
                                         if name != DEV_FILE})
            with self.assertRaises(PolicyConfigurationError) as caught:
                FilePolicies(source)
            self.assertEqual((caught.exception.code, caught.exception.name), (C.MISSING_FILE, DEV_FILE))
            self.assertEqual(source.reads, [DEV_FILE])

    def test_s03_an_invalid_hom_file_also_stops_a_dev_invocation(self):
        # Zero is valid in HOM since D51 (#233): the invalid values are the two outside the range.
        for value in (b'-1', b'8761'):
            with self.subTest(soak_hours=value):
                invalid = INITIAL_DOCUMENTS[HOM_FILE].replace(b'"soak_hours": 0', b'"soak_hours": ' + value)
                self.assertNotEqual(invalid, INITIAL_DOCUMENTS[HOM_FILE])
                with self.assertRaises(PolicyConfigurationError) as caught:
                    FilePolicies(MemoryPolicySource({**INITIAL_DOCUMENTS, HOM_FILE: invalid}))
                self.assertEqual((caught.exception.code, caught.exception.name, caught.exception.field),
                                 (C.SOAK_OUT_OF_RANGE, HOM_FILE, '/soak_hours'))

    def test_s03_the_published_hom_file_matches_the_admitted_window(self):
        # Every invocation reads the exact policy bytes reviewed for the first HOM window in #42.
        published = (Path(__file__).resolve().parents[3] / 'policies' / HOM_FILE).read_bytes()
        self.assertEqual(hashlib.sha256(published).hexdigest(),
                         '7d8ac452c3112f7e129feb1802f0454d4de5e6ec40f48fc16e460059c1c3d9cb')
        policy = decode_promotion(HOM_FILE, HOM, published)
        self.assertEqual(policy, PromotionPolicy(HOM, True, (UnitId('dotnet10'), UnitId('nodejs24')), timedelta(0)))

    def test_s04_the_snapshot_survives_an_emptied_source(self):
        policies, source = self.build(with_quarantine(DIGEST_A))
        before = snapshot_values(policies)
        source.documents.clear()
        self.assertEqual(snapshot_values(policies), before)
        self.assertEqual(source.reads, list(POLICY_FILES))

    def test_s04_the_snapshot_survives_files_changed_or_removed_on_disk(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'policies'
            (root / 'promotion').mkdir(parents=True)
            for name, content in INITIAL_DOCUMENTS.items():
                (root / name).write_bytes(content)
            policies = FilePolicies(PolicyDirectory(root))
            before = snapshot_values(policies)
            (root / DEV_FILE).write_bytes(DEV_DOCUMENT.replace(b'"enabled": true', b'"enabled": false'))
            (root / QUARANTINE_FILE).unlink()
            (root / PRODUCERS_FILE).write_bytes(b'not json')
            self.assertEqual(snapshot_values(policies), before)
            self.assertTrue(policies.promotion(DEV).enabled)

    def test_s05_provenance_is_the_digest_of_the_bytes_read(self):
        policies, _ = self.build()
        self.assertEqual(policies.provenance, tuple((name, INITIAL_SHA256[name]) for name in POLICY_FILES))
        again, _ = self.build()
        self.assertEqual(again.provenance, policies.provenance)
        spaced = {**INITIAL_DOCUMENTS, DEV_FILE: DEV_DOCUMENT.replace(b'{\n', b'{ \n', 1)}
        other, _ = self.build(spaced)
        self.assertEqual(other.provenance[0], (DEV_FILE, hashlib.sha256(spaced[DEV_FILE]).hexdigest()))
        self.assertNotEqual(other.provenance[0], policies.provenance[0])
        self.assertEqual(other.provenance[1:], policies.provenance[1:])
        self.assertEqual(snapshot_values(other)[:5], snapshot_values(policies)[:5])

    def test_s05_provenance_is_what_the_source_declared(self):
        # The pure side checks only the form of the digest: the source is trusted for its value.
        declared = 'f' * 64
        source = AnswersWith(lambda name: PolicyFile(name, INITIAL_DOCUMENTS[name], declared))
        self.assertEqual(FilePolicies(source).provenance, tuple((name, declared) for name in POLICY_FILES))

    def test_s06_promotion_needs_an_environment(self):
        policies, _ = self.build()
        for value in ('DEV', None, 'HOM', 0):
            with self.subTest(value=value):
                with self.assertRaises(TypeError):
                    policies.promotion(value)
        self.assertEqual(policies.promotion(HOM), PromotionPolicy(HOM, False, (), timedelta(0)))   # 6 h until D51
        self.assertEqual('DEV', DEV)    # why the explicit isinstance is needed (F16)

    def test_s07_defects_of_the_source(self):
        with self.assertRaises(TypeError):
            FilePolicies(object())
        for answer in (lambda name: INITIAL_DOCUMENTS[name],
                       lambda name: None,
                       lambda name: PolicyFile(PRODUCERS_FILE, b'{}', 'a' * 64)):
            source = AnswersWith(answer)
            with self.subTest(answer=answer):
                with self.assertRaises(TypeError):
                    FilePolicies(source)
                self.assertEqual(source.reads, [DEV_FILE])
        for arguments in ((DEV_FILE, b'x', 'A' * 64), (DEV_FILE, b'x', 'a' * 63), (DEV_FILE, b'x', None),
                          ('promotion/PROD.json', b'x', 'a' * 64), (None, b'x', 'a' * 64),
                          (DEV_FILE, 'x', 'a' * 64), (DEV_FILE, bytearray(b'x'), 'a' * 64)):
            with self.subTest(arguments=arguments):
                with self.assertRaises(ValueError):
                    PolicyFile(*arguments)

    def test_s07_an_error_of_the_source_propagates_as_it_came(self):
        failure = RuntimeError('source defect')
        source = AnswersWith(lambda name: (_ for _ in ()).throw(failure))
        with self.assertRaises(RuntimeError) as caught:
            FilePolicies(source)
        self.assertIs(caught.exception, failure)
        refusal = PolicyConfigurationError(C.UNREADABLE_FILE, DEV_FILE, 'denied')
        source = AnswersWith(lambda name: (_ for _ in ()).throw(refusal))
        with self.assertRaises(PolicyConfigurationError) as caught:
            FilePolicies(source)
        self.assertIs(caught.exception, refusal)

    def test_s08_too_large_from_a_memory_source(self):
        large = DEV_DOCUMENT.rstrip(b'\n') + b' ' * (MAX_POLICY_BYTES + 1 - len(DEV_DOCUMENT.rstrip(b'\n')))
        self.assertEqual(len(large), MAX_POLICY_BYTES + 1)
        with self.assertRaises(PolicyConfigurationError) as caught:
            FilePolicies(MemoryPolicySource({**INITIAL_DOCUMENTS, DEV_FILE: large}))
        self.assertEqual((caught.exception.code, caught.exception.name, caught.exception.field),
                         (C.FILE_TOO_LARGE, DEV_FILE, ''))
        exact = large[:-1]          # edge: the limit itself is read and decoded
        self.assertEqual(len(exact), MAX_POLICY_BYTES)
        policies = FilePolicies(MemoryPolicySource({**INITIAL_DOCUMENTS, DEV_FILE: exact}))
        self.assertTrue(policies.promotion(DEV).enabled)

    def test_s09_the_configuration_error(self):
        self.assertFalse(issubclass(PolicyConfigurationError, ValueError))
        self.assertFalse(issubclass(PolicyConfigurationError, PortError))
        self.assertEqual(PolicyConfigurationError.__bases__, (Exception,))
        with self.assertRaises(PolicyConfigurationError) as caught:
            decode_promotion(DEV_FILE, DEV, DEV_DOCUMENT.replace(b'"go1-26"', b'"go1-24"', 1))
        error = caught.exception
        self.assertEqual((error.code, error.name, error.field), (C.UNKNOWN_UNIT, DEV_FILE, '/units/0/unit'))
        self.assertIsInstance(error.__cause__, IdentityError)
        self.assertEqual(str(error), f'{DEV_FILE}#/units/0/unit: UNKNOWN_UNIT: {error.detail}')
        with self.assertRaises(PolicyConfigurationError) as caught:
            decode_quarantine(QUARANTINE_FILE, b'\xff')
        self.assertIsInstance(caught.exception.__cause__, UnicodeDecodeError)
        self.assertEqual(str(caught.exception), f'{QUARANTINE_FILE}: INVALID_ENCODING: {caught.exception.detail}')
        made = PolicyConfigurationError(C.MISSING_FILE, PRODUCERS_FILE, 'absent')
        self.assertEqual((made.code, made.name, made.detail, made.field), (C.MISSING_FILE, PRODUCERS_FILE,
                                                                           'absent', ''))
        for arguments in (('MISSING_FILE', PRODUCERS_FILE, 'absent'), (C.MISSING_FILE, PRODUCERS_FILE, ''),
                          (C.MISSING_FILE, None, 'absent')):
            with self.subTest(arguments=arguments):
                with self.assertRaises(TypeError):
                    PolicyConfigurationError(*arguments)

    def test_s10_no_read_and_no_clock_after_construction(self):
        source = FailingAfterConstruction(with_quarantine(DIGEST_A))
        policies = FilePolicies(source)
        source.armed = True
        for _ in range(3):
            values = snapshot_values(policies)
        self.assertEqual(values[0], PromotionPolicy(DEV, True, (UnitId('go1-26'), UnitId('python3-14')),
                                                    timedelta(0)))
        self.assertEqual(values[3], frozenset({DIGEST_A}))
        self.assertEqual(source.reads, list(POLICY_FILES))

    def test_s10_every_call_returns_the_same_objects(self):
        policies, _ = self.build(with_quarantine(DIGEST_A))
        first_call, second_call = snapshot_values(policies), snapshot_values(policies)
        for one, other in zip(first_call, second_call):
            self.assertIs(one, other)

    def test_s11_snapshots_are_independent_and_module_state_never_changes(self):
        modules = (file_policies, policy_codec)
        before = [{key: id(value) for key, value in vars(module).items()} for module in modules]
        one, _ = self.build(with_quarantine(DIGEST_A))
        other, _ = self.build(with_quarantine(DIGEST_B))
        self.assertEqual(one.quarantined(), frozenset({DIGEST_A}))
        self.assertEqual(other.quarantined(), frozenset({DIGEST_B}))
        self.assertEqual(before, [{key: id(value) for key, value in vars(module).items()} for module in modules])
        with self.assertRaises(AttributeError):
            one.extra = 1

    def test_s12_entries_in_file_order_and_the_digest_set(self):
        policies, _ = self.build(with_quarantine(DIGEST_B, DIGEST_A))
        self.assertEqual([entry.digest for entry in policies.quarantine_entries], [DIGEST_B, DIGEST_A])
        self.assertEqual(policies.quarantined(), {entry.digest for entry in policies.quarantine_entries})
        empty, _ = self.build({**INITIAL_DOCUMENTS, QUARANTINE_FILE: QUARANTINE_DOCUMENT})
        self.assertEqual((empty.quarantine_entries, empty.quarantined()), ((), frozenset()))


if __name__ == '__main__':
    unittest.main()
