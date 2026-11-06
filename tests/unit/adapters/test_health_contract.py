"""Health contract (KI-33 §11.1) and its load rule R-1 (§4.3), KI-34 slice 1.

Every invalid form of R-1 is refused at load with one SM-02 event, and no reading runs on it:
``read_health`` never calls the reader. The reference contract carries every §5.2 signal with
the owner's decisions of #49: D-KI33-1 (b), D-KI33-2 (a), D-KI33-3 (c) and D-KI33-4 (a).
"""
from datetime import date, datetime, timezone
import copy
import hashlib
import json
import unittest

from distroless_factory.adapters.health_classification import read_health
from distroless_factory.adapters.health_contract import (
    ContractRefused, Deadline, Destination, INPUT_SIGNALS, KNOWN_REASONS, Outcome, SIGNALS, Severity, Source,
    TIME_SIGNALS, event_id, load_contract,
)
from distroless_factory.lifecycle.model import Environment
from tests.unit.adapters.test_health_fixtures import contract_bytes

OWNER = 'TomasAlric'
REPOSITORY = 'alric-corp/alric-containers-image-base-v2'
# The §5.2 "Severidade proposta" column on the §5.1 scale (D-KI33-4 (a)); the input signals
# keep the open ⟨D-KI33-4⟩ as ``pending``. SL-05 is the row of the amendment at 86fe0cf4.
TABLE_SEVERITY = {
    'SA-01': 'high', 'SA-02': 'high', 'SA-03': 'medium', 'SA-04': 'high', 'SA-05': 'high',
    'SH-01': 'high', 'SH-02': 'critical', 'SH-03': 'critical', 'SH-04': 'medium', 'SH-05': 'critical',
    'SC-01': 'critical', 'SC-02': 'critical', 'SC-03': 'critical', 'SC-04': 'informational',
    'SL-01': 'medium', 'SL-02': 'high', 'SL-03': 'informational', 'SL-04': 'medium', 'SL-05': 'high',
    'SM-01': 'high', 'SM-02': 'high', 'SD-01': 'pending', 'SD-02': 'pending', 'SD-03': 'pending',
}
# The §5.2 "Prazo" column; ⟨D-KI33-3⟩ is ``no-time-threshold`` for the time signals and the
# §5.1 review cycle for the medium ones (D-KI33-3 (c)).
TABLE_DEADLINE = {
    'SA-01': 'before-next-write', 'SA-02': 'before-next-write', 'SA-03': 'no-time-threshold',
    'SA-04': 'before-next-schedule', 'SA-05': 'before-next-write', 'SH-01': 'before-next-write',
    'SH-02': 'immediate', 'SH-03': 'immediate', 'SH-04': 'review-cycle', 'SH-05': 'immediate',
    'SC-01': 'immediate', 'SC-02': 'immediate', 'SC-03': 'immediate', 'SC-04': 'each-reading',
    'SL-01': 'no-time-threshold', 'SL-02': 'before-next-window', 'SL-03': 'none-by-date',
    'SL-04': 'review-cycle', 'SL-05': 'before-next-window', 'SM-01': 'no-time-threshold', 'SM-02': 'before-next-reading',
    'SD-01': 'input-defined', 'SD-02': 'input-defined', 'SD-03': 'input-defined',
}


def reference():
    return json.loads(contract_bytes())


def encode(document):
    return json.dumps(document, ensure_ascii=False, indent=2).encode('utf-8')


def signal_of(document, ident):
    return next(item for item in document['signals'] if item['id'] == ident)


def edited(change):
    document = reference()
    change(document)
    return encode(document)


def set_field(ident, name, value):
    def change(document):
        signal_of(document, ident)[name] = value
    return change


def drop_field(ident, name):
    def change(document):
        del signal_of(document, ident)[name]
    return change


class Recorder:
    """A reader that only counts its calls; R-1 says it is never called on an invalid contract."""

    def __init__(self):
        self.calls = 0

    def __call__(self, contract, environment):
        self.calls += 1
        raise AssertionError('no reading runs on an invalid contract')


# Every invalid form, each built from the reference contract.
INVALID = {
    'owner missing': drop_field('SH-05', 'owner'),
    'owner null': set_field('SH-05', 'owner', None),
    'owner blank': set_field('SH-05', 'owner', '  '),
    'owner placeholder': set_field('SH-05', 'owner', '⟨D-KI33-1⟩'),
    'owner with a colon': set_field('SH-05', 'owner', 'role:owner'),
    'owner not text': set_field('SH-05', 'owner', 7),
    'destination missing': drop_field('SC-01', 'destination'),
    'destination null': set_field('SC-01', 'destination', None),
    'destination unknown kind': set_field('SC-01', 'destination', {'kind': 'email', 'repository': REPOSITORY}),
    'destination bad repository': set_field('SC-01', 'destination', {'kind': 'github-issue', 'repository': 'v2'}),
    'destination extra field': set_field('SC-01', 'destination',
                                         {'kind': 'github-issue', 'repository': REPOSITORY, 'label': 'ack'}),
    'deadline missing': drop_field('SH-01', 'ack_deadline'),
    'deadline null': set_field('SH-01', 'ack_deadline', None),
    'deadline blank': set_field('SH-01', 'ack_deadline', ''),
    'deadline unknown': set_field('SH-01', 'ack_deadline', '48h'),
    'deadline reserved to the classifier': set_field('SH-01', 'ack_deadline', 'coherent-confirmation'),
    'no-time-threshold on a structural signal': set_field('SC-01', 'ack_deadline', 'no-time-threshold'),
    'time signal with an alerting deadline': set_field('SL-01', 'ack_deadline', 'immediate'),
    'input deadline on another signal': set_field('SA-01', 'ack_deadline', 'input-defined'),
    'severity unknown': set_field('SA-01', 'severity', 'alta'),
    'severity null': set_field('SA-01', 'severity', None),
    'severity pending outside an input': set_field('SA-01', 'severity', 'pending'),
    'source unknown': set_field('SA-04', 'source', 'actions:logs'),
    'source of another signal': set_field('SA-04', 'source', 'ports:catalog'),
    'criterion blank': set_field('SA-04', 'criterion', ' '),
    'action missing': drop_field('SA-04', 'action'),
    'unknown signal field': set_field('SA-04', 'threshold_hours', 24),
    'signal missing': lambda document: document['signals'].remove(signal_of(document, 'SC-03')),
    'signal repeated': lambda document: document['signals'].append(copy.deepcopy(signal_of(document, 'SC-03'))),
    'signal unknown': lambda document: document['signals'].append(dict(signal_of(document, 'SC-03'), id='SC-09')),
    'signal not an object': lambda document: document['signals'].append('SC-09'),
    'signals not a list': lambda document: document.update(signals={}),
    'contract owner missing': lambda document: document.pop('owner'),
    'contract owner blank': lambda document: document.update(owner=''),
    'SM-02 owner differs from the contract owner': set_field('SM-02', 'owner', 'someone-else'),
    'SM-01 owner differs from the contract owner': set_field('SM-01', 'owner', 'someone-else'),
    'known reason missing': lambda document: document['known'].pop(),
    'known reason repeated': lambda document: document['known'].append(copy.deepcopy(document['known'][0])),
    'known reason not a decision': lambda document: document['known'].append(
        {'reason': 'STABLE_DIVERGED', 'owner': OWNER, 'motive': 'not a decision'}),
    'known owner missing': lambda document: document['known'][0].pop('owner'),
    'known motive blank': lambda document: document['known'][0].update(motive=''),
    'input adopted': lambda document: document['inputs']['KI-17'].update(adopted=True),
    'input adopted with a decided severity': lambda document: (
        document['inputs']['KI-17'].update(adopted=True), signal_of(document, 'SD-01').update(severity='high')),
    'input missing': lambda document: document['inputs'].pop('KI-41'),
    'input extra': lambda document: document['inputs'].update({'KI-99': {'adopted': False}}),
    'input not a boolean': lambda document: document['inputs']['KI-18'].update(adopted='no'),
    'budget zero': lambda document: document.update(budget={'github_requests': 0}),
    'budget boolean': lambda document: document.update(budget={'github_requests': True}),
    'budget text': lambda document: document.update(budget={'github_requests': '100'}),
    'budget extra field': lambda document: document.update(budget={'github_requests': None, 'per': 'hour'}),
    'environment HOM': lambda document: document.update(environments=['DEV', 'HOM']),
    'environment unknown': lambda document: document.update(environments=['PROD']),
    'environment repeated': lambda document: document.update(environments=['DEV', 'DEV']),
    'environments empty': lambda document: document.update(environments=[]),
    'record wrong': lambda document: document.update(record='health'),
    'schema version boolean': lambda document: document.update(schema_version=True),
    'schema version two': lambda document: document.update(schema_version=2),
    'unknown top-level field': lambda document: document.update(channel='issues'),
    'credential: ARN': set_field('SC-02', 'action', 'assume arn:aws:iam::123456789012:role/x'),
    'credential: access key id': set_field('SC-02', 'action', 'key AKIAIOSFODNN7EXAMPLE'),
    'credential: temporary key id': set_field('SC-02', 'action', 'key ASIAIOSFODNN7EXAMPLE'),
    'credential: signed request parameter': set_field('SC-02', 'action', 'use X-Amz-Signature=abc'),
    'credential: GitHub token': set_field('SC-02', 'action', 'token ghp_0123456789abcdefghij'),
    'credential: fine-grained token': set_field('SC-02', 'action', 'token github_pat_0123'),
    'credential: URL': set_field('SC-02', 'action', 'see https://example.com/x?y=1'),
    'credential in a known motive': lambda document: document['known'][0].update(motive='arn:aws:s3:::bucket'),
}
RAW_INVALID = {
    'not JSON': b'{"record": ',
    'not an object': b'[]',
    'not UTF-8': b'\xff\xfe{}',
    'byte order mark': '﻿{}'.encode('utf-8'),
    'duplicate key': b'{"record": "health-contract", "record": "health-contract"}',
    'NaN': b'{"schema_version": NaN}',
    'lone surrogate': b'{"owner": "\\ud800"}',
}


class ReferenceContractTests(unittest.TestCase):
    def setUp(self):
        self.contract = load_contract(contract_bytes())

    def test_every_signal_of_the_table_is_present_once_with_every_field(self):
        document = reference()
        self.assertEqual([item['id'] for item in document['signals']], list(SIGNALS))
        for item in document['signals']:
            with self.subTest(signal=item['id']):
                self.assertEqual(set(item), {'id', 'source', 'criterion', 'severity', 'owner', 'destination',
                                             'ack_deadline', 'action'})
        self.assertEqual(tuple(spec.id for spec in self.contract.signals), tuple(SIGNALS))

    def test_the_owner_holds_every_role_and_the_issue_is_the_destination(self):
        # D-KI33-1 (b) and D-KI33-2 (a).
        self.assertEqual(self.contract.owner, OWNER)
        for spec in self.contract.signals:
            with self.subTest(signal=spec.id):
                self.assertEqual(spec.owner, OWNER)
                self.assertEqual(spec.destination, Destination('github-issue', REPOSITORY))
        for state in self.contract.known:
            self.assertEqual(state.owner, OWNER)

    def test_severity_deadline_and_source_follow_the_table(self):
        for spec in self.contract.signals:
            with self.subTest(signal=spec.id):
                self.assertIs(spec.severity, Severity(TABLE_SEVERITY[spec.id]))
                self.assertIs(spec.ack_deadline, Deadline(TABLE_DEADLINE[spec.id]))
                self.assertIs(spec.source, SIGNALS[spec.id])

    def test_no_time_threshold_and_no_input_adopted(self):
        # D-KI33-3 (c): the time signals have no threshold; §11.3: no input is adopted yet.
        self.assertEqual({spec.id for spec in self.contract.signals
                          if spec.ack_deadline is Deadline.NO_TIME_THRESHOLD}, TIME_SIGNALS)
        self.assertEqual(self.contract.inputs, (('KI-17', False), ('KI-18', False), ('KI-41', False)))
        self.assertEqual({spec.id for spec in self.contract.signals if spec.severity is Severity.PENDING},
                         set(INPUT_SIGNALS))

    def test_known_states_have_owner_and_motive(self):
        self.assertEqual(tuple(state.reason for state in self.contract.known), KNOWN_REASONS)
        for state in self.contract.known:
            self.assertTrue(state.motive.strip())

    def test_environment_budget_and_digest(self):
        self.assertEqual(self.contract.environments, (Environment.DEV,))
        self.assertIsNone(self.contract.github_request_budget)
        self.assertEqual(self.contract.sha256, hashlib.sha256(contract_bytes()).hexdigest())

    def test_sources_are_the_closed_vocabulary(self):
        self.assertEqual(set(SIGNALS.values()) | {Source.CONTRACT}, set(Source))


class InvalidContractTests(unittest.TestCase):
    def assert_refused(self, body):
        recorder = Recorder()
        with self.assertRaises(ContractRefused) as caught:
            read_health(body, Environment.DEV, recorder)
        self.assertEqual(recorder.calls, 0, 'no reading runs on an invalid contract')
        refusal = caught.exception
        self.assertTrue(refusal.problems)
        event = refusal.event
        digest = hashlib.sha256(body).hexdigest()
        self.assertEqual((event.signal, event.outcome, event.subject, event.date, event.environment),
                         ('SM-02', Outcome.FAILURE, digest, None, None))
        self.assertEqual(event.event_id, event_id('SM-02', digest, None))
        with self.assertRaises(ContractRefused):
            load_contract(body)
        return refusal

    def test_every_invalid_form_is_refused_with_sm02_before_any_reading(self):
        for name, change in INVALID.items():
            with self.subTest(form=name):
                self.assert_refused(edited(change))

    def test_every_malformed_document_is_refused_with_sm02_before_any_reading(self):
        for name, body in RAW_INVALID.items():
            with self.subTest(form=name):
                self.assert_refused(body)

    def test_the_refusal_goes_to_the_contract_owner(self):
        refusal = self.assert_refused(edited(drop_field('SH-05', 'owner')))
        self.assertEqual(refusal.event.owner, OWNER)
        self.assertEqual(refusal.event.destination, Destination('github-issue', REPOSITORY))
        self.assertIs(refusal.event.severity, Severity.HIGH)
        self.assertIs(refusal.event.deadline, Deadline.BEFORE_NEXT_READING)

    def test_without_a_contract_owner_the_refusal_takes_the_sm02_owner(self):
        refusal = self.assert_refused(edited(lambda document: document.pop('owner')))
        self.assertEqual(refusal.event.owner, OWNER)

    def test_without_any_trusted_owner_the_refusal_has_no_recipient_and_still_blocks(self):
        def change(document):
            document.pop('owner')
            signal_of(document, 'SM-02')['owner'] = None
        refusal = self.assert_refused(edited(change))
        self.assertIsNone(refusal.event.owner)
        self.assertIsNone(refusal.event.destination)
        self.assertIs(refusal.event.severity, Severity.HIGH)

    def test_one_refusal_per_contract_version(self):
        body = edited(drop_field('SH-05', 'owner'))
        first = self.assert_refused(body).event.event_id
        self.assertEqual(self.assert_refused(body).event.event_id, first)
        other = edited(drop_field('SH-04', 'owner'))
        self.assertNotEqual(self.assert_refused(other).event.event_id, first)

    def test_problems_never_repeat_a_value_of_the_contract(self):
        planted = 'AKIAIOSFODNN7EXAMPLE'
        for change in (set_field('SA-01', 'severity', planted), set_field('SA-04', 'source', planted),
                       set_field('SH-01', 'ack_deadline', planted), set_field('SC-02', 'action', planted),
                       lambda document: document.update(environments=[planted]),
                       lambda document: document.update({planted: 1}),
                       lambda document: document['signals'].append(dict(signal_of(document, 'SC-03'), id=planted))):
            refusal = self.assert_refused(edited(change))
            self.assertNotIn(planted, str(refusal))
            self.assertNotIn(planted, repr(refusal.event))

    def test_problems_name_the_missing_field(self):
        problems = self.assert_refused(edited(drop_field('SH-05', 'owner'))).problems
        self.assertTrue(any('SH-05' in problem and 'owner' in problem for problem in problems), problems)

    def test_a_valid_contract_calls_the_reader_once(self):
        calls = []

        def reader(contract, environment):
            calls.append((contract.sha256, environment))
            raise LookupError('stop after the call')

        with self.assertRaises(LookupError):
            read_health(contract_bytes(), Environment.DEV, reader)
        self.assertEqual(calls, [(hashlib.sha256(contract_bytes()).hexdigest(), Environment.DEV)])

    def test_an_environment_without_signals_is_refused_before_reading(self):
        recorder = Recorder()
        with self.assertRaises(ValueError):
            read_health(contract_bytes(), Environment.HOM, recorder)
        self.assertEqual(recorder.calls, 0)

    def test_the_contract_must_be_bytes(self):
        with self.assertRaises(TypeError):
            load_contract(contract_bytes().decode('utf-8'))


def positions(value, path=()):
    """Every node of a JSON document but its root, as a key path."""
    items = value.items() if isinstance(value, dict) else enumerate(value) if isinstance(value, list) else ()
    for key, item in items:
        yield path + (key,)
        yield from positions(item, path + (key,))


def placed(path, value):
    document = reference()
    current = document
    for key in path[:-1]:
        current = current[key]
    current[path[-1]] = value
    return encode(document)


class UnexpectedTypeTests(unittest.TestCase):
    """R-1 for JSON values of an unexpected type (review F2 on 173df04): a list or an object
    where a closed value is expected is refused like any other invalid form, with SM-02 bound to
    the version and before any reading, never with ``TypeError``."""

    assert_refused = InvalidContractTests.assert_refused
    # The seven positions of the review, each with an array and an object: 14 cases.
    POSITIONS = {
        'source': ('signals', 0, 'source'), 'severity': ('signals', 0, 'severity'), 'id': ('signals', 0, 'id'),
        'ack_deadline': ('signals', 0, 'ack_deadline'), 'destination.kind': ('signals', 0, 'destination', 'kind'),
        'known[].reason': ('known', 0, 'reason'), 'environments[]': ('environments', 0),
    }
    # The controls that already gave SM-02 on 173df04.
    CONTROLS = {
        'unknown source': (('signals', 0, 'source'), 'unknown-source'),
        'unknown severity': (('signals', 0, 'severity'), 'unknown-severity'),
        'owner missing': (('signals', 0, 'owner'), None),
    }

    def test_the_seven_positions_refuse_arrays_and_objects(self):
        for name, path in self.POSITIONS.items():
            for value in ([], {}):
                with self.subTest(position=name, value=type(value).__name__):
                    refusal = self.assert_refused(placed(path, value))
                    self.assertEqual(refusal.event.owner, OWNER)
                    self.assertEqual(refusal.event.destination, Destination('github-issue', REPOSITORY))

    def test_the_controls_still_refuse(self):
        for name, (path, value) in self.CONTROLS.items():
            with self.subTest(control=name):
                self.assertEqual(self.assert_refused(placed(path, value)).event.owner, OWNER)

    def test_every_position_refuses_an_array_or_an_object(self):
        # Example is not limit: every node of the reference, not only the seven of the review.
        # No node of the reference takes a container of the other kind, so each one is refused.
        for path in positions(reference()):
            for value in ([], {}):
                with self.subTest(path=path, value=type(value).__name__):
                    recorder = Recorder()
                    with self.assertRaises(ContractRefused) as caught:
                        read_health(placed(path, value), Environment.DEV, recorder)
                    self.assertEqual((recorder.calls, caught.exception.event.signal), (0, 'SM-02'))

    def test_any_scalar_anywhere_loads_or_is_refused_never_raises_otherwise(self):
        for path in positions(reference()):
            for value in (0, 7, True, False, None, 1.5, '', 'x'):
                with self.subTest(path=path, value=value):
                    body = placed(path, value)
                    try:
                        load_contract(body)
                    except ContractRefused as refusal:
                        self.assertEqual(refusal.event.signal, 'SM-02')

    def test_the_reference_still_loads(self):
        self.assertEqual(load_contract(contract_bytes()).sha256, hashlib.sha256(contract_bytes()).hexdigest())


class EventIdTests(unittest.TestCase):
    """R-4: the same signal, subject and date give the same id; another date gives another."""

    def test_same_signal_subject_and_date_give_the_same_id(self):
        self.assertEqual(event_id('SC-01', 'go1-26', date(2026, 11, 3), Environment.DEV),
                         event_id('SC-01', 'go1-26', date(2026, 11, 3), Environment.DEV))

    def test_each_part_of_the_identity_changes_the_id(self):
        base = event_id('SC-01', 'go1-26', date(2026, 11, 3), Environment.DEV)
        for other in (event_id('SC-01', 'go1-26', date(2026, 11, 4), Environment.DEV),
                      event_id('SC-02', 'go1-26', date(2026, 11, 3), Environment.DEV),
                      event_id('SC-01', 'go1-26-dev', date(2026, 11, 3), Environment.DEV),
                      event_id('SC-01', 'go1-26', date(2026, 11, 3), Environment.HOM),
                      event_id('SC-01', 'go1-26', None, Environment.DEV)):
            self.assertNotEqual(other, base)

    def test_the_id_is_the_sha256_of_the_canonical_identity(self):
        payload = b'{"date":"2026-11-03","environment":"DEV","signal":"SC-01","subject":"go1-26"}'
        self.assertEqual(event_id('SC-01', 'go1-26', date(2026, 11, 3), Environment.DEV),
                         hashlib.sha256(payload).hexdigest())

    def test_invalid_parts_are_refused(self):
        for args in (('SC-99', 'go1-26', None), ('SC-01', '', None), ('SC-01', 7, None),
                     ('SC-01', 'go1-26', datetime(2026, 11, 3, tzinfo=timezone.utc)),
                     ('SC-01', 'go1-26', '2026-11-03')):
            with self.subTest(args=args), self.assertRaises(ValueError):
                event_id(*args)
        with self.assertRaises(ValueError):
            event_id('SC-01', 'go1-26', None, 'DEV')


if __name__ == '__main__':
    unittest.main()
