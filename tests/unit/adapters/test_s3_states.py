"""CO-03 storage boundaries and real lifecycle use cases over the public model.

Scripted returns are defensive protocol tests. Interleavings do not authorize
concurrent Factory writers or prove a hosted lock, fencing or AWS conformance.
"""
from dataclasses import replace
import unittest
from unittest.mock import Mock, patch

from distroless_factory.adapters.s3_receipts import ResponseLost, S3TerminalReceipts, StorageError
from distroless_factory.adapters.s3_states import S3UnitStates
from distroless_factory.adapters.state_codec import decode_state, encode_state
from distroless_factory.lifecycle.identity import OperationId
from distroless_factory.lifecycle.model import (
    ArtifactState, Gate, Hold, HoldCause, TerminalStatus, Watermark,
)
from distroless_factory.lifecycle.ports import AccessDenied, Indeterminate, RecordIntegrityError
from distroless_factory.lifecycle.usecases import (
    READ_BACK_ATTEMPTS, Attempt, EndCause, ReconcileClass, ReconcileMode, UnitOutcome, execute_promotion,
    plan_promotion, reconcile_operation,
)
from tests.architecture.test_domain_import import probe
from tests.reference_s3.model import FakeBucket, S3Error, WriteResponseLost
from tests.unit.adapters.model_transport import ModelTransport
from tests.unit.adapters.scripted_transport import ScriptedTransport, Step
from tests.unit.lifecycle.usecase_fakes import DEV, GO, HOM, OP, PY, World, context, release

KEY = 'v2/DEV/state/go1-26.json'
CANDIDATE = release()
STATE = ArtifactState(DEV, 'go1-26', CANDIDATE.ref, CANDIDATE.image('go1-26').digest,
                      Watermark(CANDIDATE.ref))
BODY = encode_state(STATE)


def arrangement(**kwargs):
    bucket = FakeBucket(**kwargs)
    transport = Mock(wraps=ModelTransport(bucket))
    return bucket, transport, S3UnitStates(transport)


def names(transport):
    return [call[0] for call in transport.mock_calls]


def versions(bucket, prefix='v2/'):
    """Complete enumeration through public pages, then version-specific GETs."""
    result, cursor = [], (None, None)
    while True:
        page = bucket.list_object_versions(prefix, key_marker=cursor[0], version_id_marker=cursor[1])
        result.extend((entry.key, entry.version_id, entry.is_delete_marker,
                       None if entry.is_delete_marker else
                       bucket.get_object(entry.key, version_id=entry.version_id).body)
                      for entry in page.versions)
        if not page.is_truncated:
            return tuple(result)
        cursor = page.next_key_marker, page.next_version_id_marker


class MutableBridgeTests(unittest.TestCase):
    def test_put_is_unconditional_and_get_reads_current_without_a_version_id(self):
        bucket = FakeBucket()
        bridge = ModelTransport(bucket)
        with patch.object(bucket, 'put_object', wraps=bucket.put_object) as put:
            first = bridge.put(KEY, b'first')
            second = bridge.put(KEY, b'second')
            self.assertEqual(put.call_args_list[0].args, (KEY, b'first'))
            self.assertEqual(put.call_args_list[1].args, (KEY, b'second'))
            self.assertEqual([call.kwargs for call in put.call_args_list], [{}, {}])
        self.assertNotEqual(first, second)
        with patch.object(bucket, 'get_object', wraps=bucket.get_object) as get:
            self.assertEqual(bridge.get(KEY), b'second')
            get.assert_called_once_with(KEY)

    def test_public_model_errors_are_translated_with_their_cause(self):
        for method, primitive, args in (('put', 'put_object', (KEY, BODY)),
                                         ('get', 'get_object', (KEY,))):
            for error in (S3Error(403, 'AccessDenied'), WriteResponseLost(False)):
                with self.subTest(method=method, error=type(error).__name__):
                    bucket = FakeBucket()
                    bucket.fail(primitive, error)
                    with self.assertRaises(StorageError if isinstance(error, S3Error) else ResponseLost) as caught:
                        getattr(ModelTransport(bucket), method)(*args)
                    self.assertIs(caught.exception.__cause__, error)

    def test_scripted_mutable_methods_preserve_exact_arguments_and_completion(self):
        transport = ScriptedTransport((Step('put', (KEY, BODY), 'opaque'), Step('get', (KEY,), BODY)))
        self.assertEqual(transport.put(KEY, BODY), 'opaque')
        self.assertEqual(transport.get(KEY), BODY)
        transport.assert_finished()
        self.assertEqual(transport.calls, [('put', KEY, BODY), ('get', KEY)])
        with self.assertRaises(AssertionError):
            transport.get(KEY)


class StateStorageTests(unittest.TestCase):
    def test_imports_have_no_external_effect(self):
        report, _ = probe('distroless_factory.adapters.s3_states',
                          'distroless_factory.adapters.state_codec',
                          'distroless_factory.adapters.json_records')
        self.assertEqual(report['effects'], [])

    def test_read_absence_is_one_current_get_and_no_write_or_listing(self):
        bucket, transport, adapter = arrangement()
        self.assertIsNone(adapter.read(DEV, STATE.artifact))
        self.assertEqual(names(transport), ['get'])
        transport.get.assert_called_once_with(KEY)

    def test_invalid_read_identity_is_refused_before_transport(self):
        cases = (('DEV', 'go1-26'), (None, 'go1-26'), (1, 'go1-26'),
                 (DEV, '../go1-26'), (DEV, 'go1-26.json'), (DEV, 'GO1-26'),
                 (DEV, 'python3-12-dev'), (DEV, ''), (DEV, None))
        for environment, artifact in cases:
            with self.subTest(environment=environment, artifact=artifact):
                bucket, transport, adapter = arrangement()
                with self.assertRaises(ValueError):
                    adapter.read(environment, artifact)
                self.assertEqual(names(transport), [])
                self.assertEqual(versions(bucket), ())

    def test_write_has_exactly_one_unconditional_put_then_current_get(self):
        bucket, transport, adapter = arrangement()
        self.assertIsNone(adapter.write(STATE))
        self.assertEqual(names(transport), ['put', 'get'])
        transport.put.assert_called_once_with(KEY, BODY)
        transport.get.assert_called_once_with(KEY)
        stored = versions(bucket, KEY)
        self.assertEqual(len(stored), 1)
        self.assertEqual(stored[0][3], BODY)

    def test_overwrites_and_identical_writes_create_versions_without_preinspection(self):
        bucket, transport, adapter = arrangement(page_size=1)
        other = replace(STATE, hold=Hold(HoldCause.POST_RECOVERY, 'Operator pause.'))
        for record in (STATE, other, other):
            self.assertIsNone(adapter.write(record))
        self.assertEqual(names(transport), ['put', 'get'] * 3)
        stored = versions(bucket, KEY)
        self.assertEqual([decode_state(row[3]) for row in stored], [other, other, STATE])
        self.assertEqual(adapter.read(DEV, STATE.artifact), other)

    def test_mutable_methods_do_not_require_enabled_versioning_or_non_null_ids(self):
        for versioning in ('Enabled', 'Suspended', 'Disabled'):
            with self.subTest(versioning=versioning):
                bucket, transport, adapter = arrangement(versioning=versioning)
                self.assertIsNone(adapter.write(STATE))
                self.assertEqual(adapter.read(DEV, STATE.artifact), STATE)
                self.assertEqual(names(transport), ['put', 'get', 'get'])

    def test_current_delete_marker_is_confirmed_absence_with_the_declared_limitation(self):
        bucket, transport, adapter = arrangement()
        adapter.write(STATE)
        bucket.delete_object(KEY)
        transport.reset_mock()
        self.assertIsNone(adapter.read(DEV, STATE.artifact))
        self.assertEqual(names(transport), ['get'])
        self.assertTrue(any(row[2] for row in versions(bucket, KEY)))

    def test_read_binds_document_to_exact_environment_and_artifact(self):
        for record in (replace(STATE, environment=HOM), replace(STATE, artifact='go1-26-dev')):
            with self.subTest(record=record):
                bucket, transport, adapter = arrangement()
                bucket.put_object(KEY, encode_state(record))
                with self.assertRaises(RecordIntegrityError) as caught:
                    adapter.read(DEV, STATE.artifact)
                for text in ('read', 'get', KEY, 'write_accepted=False'):
                    self.assertIn(text, str(caught.exception))
                self.assertEqual(names(transport), ['get'])

    def test_invalid_persisted_documents_are_integrity_errors_with_read_context(self):
        for body in (b'{', b'null', b'{}', BODY + b'\n', BODY.replace(b'"schema_version":1', b'"schema_version":true')):
            with self.subTest(body=body):
                bucket, transport, adapter = arrangement()
                bucket.put_object(KEY, body)
                with self.assertRaises(RecordIntegrityError) as caught:
                    adapter.read(DEV, STATE.artifact)
                self.assertIn(KEY, str(caught.exception))
                self.assertIn('read', str(caught.exception))
                self.assertEqual(names(transport), ['get'])

    def test_invalid_input_is_refused_before_any_transport_operation(self):
        for invalid in (None, {}, BODY, 'state', 1, False):
            with self.subTest(value=invalid):
                bucket, transport, adapter = arrangement()
                with self.assertRaises(ValueError):
                    adapter.write(invalid)
                self.assertEqual(names(transport), [])
                self.assertEqual(versions(bucket), ())

    def test_surrogate_text_is_refused_before_transport_and_valid_unicode_roundtrips(self):
        for detail in ('\ud800', '\udfff', '\ud83c\udf0d'):
            with self.subTest(detail=ascii(detail)):
                bucket, transport, adapter = arrangement()
                record = replace(STATE, hold=Hold(HoldCause.INCOMPLETE_OPERATION, detail))
                with self.assertRaises(ValueError):
                    adapter.write(record)
                self.assertEqual(names(transport), [])
        for detail in ('🌍', 'reconciliação', '\U00010000\U0010ffff'):
            with self.subTest(detail=detail):
                bucket, transport, adapter = arrangement()
                record = replace(STATE, hold=Hold(HoldCause.INCOMPLETE_OPERATION, detail))
                adapter.write(record)
                self.assertEqual(adapter.read(DEV, STATE.artifact), record)

    def test_read_error_matrix_never_invents_absence_or_retries(self):
        cases = ((403, 'Anything', AccessDenied), (404, 'NoSuchBucket', Indeterminate),
                 (404, 'NotFound', Indeterminate), (500, 'InternalError', Indeterminate),
                 (503, 'SlowDown', Indeterminate), (409, 'Conflict', Indeterminate),
                 (412, 'PreconditionFailed', Indeterminate), (301, 'Redirect', Indeterminate),
                 (400, 'InvalidRequest', Indeterminate))
        for status, code, expected in cases:
            with self.subTest(status=status, code=code):
                bucket, transport, adapter = arrangement()
                fault = S3Error(status, code)
                bucket.fail('get_object', fault)
                with self.assertRaises(expected) as caught:
                    adapter.read(DEV, STATE.artifact)
                self.assertIsInstance(caught.exception.__cause__, StorageError)
                self.assertIs(caught.exception.__cause__.__cause__, fault)
                for text in ('read', 'get', KEY, str(status), code, 'write_accepted=False'):
                    self.assertIn(text, str(caught.exception))
                self.assertEqual(names(transport), ['get'])

    def test_read_response_loss_is_indeterminate_and_has_no_retry(self):
        bucket, transport, adapter = arrangement()
        bucket.fail('get_object', WriteResponseLost(False))
        with self.assertRaises(Indeterminate) as caught:
            adapter.read(DEV, STATE.artifact)
        self.assertIsInstance(caught.exception.__cause__, ResponseLost)
        self.assertIn(KEY, str(caught.exception))
        self.assertEqual(names(transport), ['get'])

    def test_write_error_matrix_has_one_put_and_no_followup_get(self):
        cases = ((403, 'Anything', AccessDenied), (404, 'NoSuchBucket', Indeterminate),
                 (404, 'NoSuchKey', Indeterminate), (500, 'InternalError', Indeterminate),
                 (409, 'ConditionalRequestConflict', Indeterminate), (412, 'PreconditionFailed', Indeterminate),
                 (400, 'InvalidRequest', Indeterminate), (301, 'Redirect', Indeterminate))
        for status, code, expected in cases:
            with self.subTest(status=status, code=code):
                bucket, transport, adapter = arrangement()
                bucket.fail('put_object', S3Error(status, code))
                with self.assertRaises(expected) as caught:
                    adapter.write(STATE)
                self.assertIsInstance(caught.exception.__cause__, StorageError)
                for text in ('write', 'put', KEY, str(status), code, 'write_accepted='):
                    self.assertIn(text, str(caught.exception))
                self.assertEqual(names(transport), ['put'])
                self.assertEqual(versions(bucket), ())

    def test_lost_write_response_with_and_without_effect_is_not_read_or_retried(self):
        for applied in (False, True):
            with self.subTest(applied=applied):
                bucket, transport, adapter = arrangement()
                bucket.fail('put_object', WriteResponseLost(False), after=applied)
                with self.assertRaises(Indeterminate) as caught:
                    adapter.write(STATE)
                self.assertIsInstance(caught.exception.__cause__, ResponseLost)
                self.assertEqual(names(transport), ['put'])
                stored = versions(bucket, KEY)
                self.assertEqual(len(stored), int(applied))
                if applied:
                    self.assertEqual(stored[0][3], BODY)
                # A separate later port call, rather than an internal retry, clarifies the effect.
                self.assertEqual(adapter.read(DEV, STATE.artifact), STATE if applied else None)

    def test_post_write_read_error_matrix_preserves_the_accepted_effect(self):
        cases = ((403, 'AccessDenied', Indeterminate), (404, 'NoSuchBucket', Indeterminate),
                 (404, 'NoSuchKey', RecordIntegrityError), (500, 'InternalError', Indeterminate),
                 (409, 'Conflict', Indeterminate), (412, 'PreconditionFailed', Indeterminate))
        for status, code, expected in cases:
            with self.subTest(status=status, code=code):
                bucket, transport, adapter = arrangement()
                bucket.fail('get_object', S3Error(status, code))
                with self.assertRaises(expected) as caught:
                    adapter.write(STATE)
                self.assertIsInstance(caught.exception.__cause__, StorageError)
                for text in ('write', 'get', KEY, str(status), code, 'write_accepted=True', 'version_id='):
                    self.assertIn(text, str(caught.exception))
                self.assertEqual(names(transport), ['put', 'get'])
                self.assertEqual(versions(bucket, KEY)[0][3], BODY)

    def test_post_write_response_loss_is_indeterminate_with_accepted_version(self):
        bucket, transport, adapter = arrangement()
        bucket.fail('get_object', WriteResponseLost(False))
        with self.assertRaises(Indeterminate) as caught:
            adapter.write(STATE)
        self.assertIsInstance(caught.exception.__cause__, ResponseLost)
        self.assertIn('write_accepted=True', str(caught.exception))
        self.assertIn('version_id=', str(caught.exception))
        self.assertEqual(names(transport), ['put', 'get'])
        self.assertEqual(versions(bucket, KEY)[0][3], BODY)

    def test_divergent_reread_is_not_normalized_or_compensated(self):
        for replacement in (encode_state(replace(STATE, hold=Hold(HoldCause.POST_RECOVERY, 'Pause.'))),
                            BODY + b'\n', b'invalid competing body'):
            with self.subTest(replacement=replacement):
                bucket, transport, adapter = arrangement(page_size=1)
                actual_get = transport.get._mock_wraps

                def overwrite_then_get(key):
                    bucket.put_object(key, replacement)
                    return actual_get(key)

                transport.get.side_effect = overwrite_then_get
                with self.assertRaises(RecordIntegrityError) as caught:
                    adapter.write(STATE)
                self.assertIn('write_accepted=True', str(caught.exception))
                self.assertIn('version_id=', str(caught.exception))
                self.assertEqual(names(transport), ['put', 'get'])
                self.assertEqual([row[3] for row in versions(bucket, KEY)], [replacement, BODY])

    def test_actual_delete_between_put_and_get_is_integrity_error_without_recreation(self):
        bucket, transport, adapter = arrangement(page_size=1)
        actual_get = transport.get._mock_wraps

        def delete_then_get(key):
            bucket.delete_object(key)
            return actual_get(key)

        transport.get.side_effect = delete_then_get
        with self.assertRaises(RecordIntegrityError) as caught:
            adapter.write(STATE)
        self.assertIn('write_accepted=True', str(caught.exception))
        self.assertEqual(names(transport), ['put', 'get'])
        stored = versions(bucket, KEY)
        self.assertEqual([row[2] for row in stored], [True, False])
        self.assertEqual(stored[1][3], BODY)

    def test_defensive_invalid_put_return_never_authorizes_a_reread(self):
        for response in (False, 1, b'version', {}, (), object()):
            with self.subTest(response=repr(response)):
                transport = ScriptedTransport((Step('put', (KEY, BODY), response),))
                with self.assertRaises(Indeterminate) as caught:
                    S3UnitStates(transport).write(STATE)
                self.assertIn(KEY, str(caught.exception))
                self.assertEqual(transport.calls, [('put', KEY, BODY)])
                transport.assert_finished()

    def test_defensive_invalid_get_return_is_not_bytes_or_absence(self):
        for response in (None, 'text', bytearray(BODY), 1, {}, ()):
            for after_write in (False, True):
                with self.subTest(response=repr(response), after_write=after_write):
                    steps = ([Step('put', (KEY, BODY), None)] if after_write else [])
                    transport = ScriptedTransport((*steps, Step('get', (KEY,), response)))
                    adapter = S3UnitStates(transport)
                    with self.assertRaises(Indeterminate) as caught:
                        adapter.write(STATE) if after_write else adapter.read(DEV, STATE.artifact)
                    self.assertIn('write_accepted=' + str(after_write), str(caught.exception))
                    if after_write:
                        self.assertIn('version_id=None', str(caught.exception))
                    transport.assert_finished()

    def test_defensive_valid_put_ids_are_opaque_and_not_a_history_policy(self):
        for version_id in (None, 'null', 'opaque-not-ordered'):
            with self.subTest(version_id=version_id):
                transport = ScriptedTransport((Step('put', (KEY, BODY), version_id), Step('get', (KEY,), BODY)))
                self.assertIsNone(S3UnitStates(transport).write(STATE))
                transport.assert_finished()

    def test_programming_exceptions_propagate_unchanged_in_each_operation(self):
        for operation in ('read', 'put', 'reread'):
            with self.subTest(operation=operation):
                error = TypeError('Transport programming defect.')
                steps = [Step('put', (KEY, BODY), None)] if operation == 'reread' else []
                steps.append(Step('put', (KEY, BODY), error) if operation == 'put' else Step('get', (KEY,), error))
                transport = ScriptedTransport(steps)
                adapter = S3UnitStates(transport)
                with self.assertRaises(TypeError) as caught:
                    adapter.read(DEV, STATE.artifact) if operation == 'read' else adapter.write(STATE)
                self.assertIs(caught.exception, error)
                transport.assert_finished()


class LifecycleOnBothS3PortsTests(unittest.TestCase):
    def arrangement(self, s3):
        world = World()
        older = world.publish(release(99))
        world.current(older)
        candidate = world.publish(release())
        bucket = FakeBucket(page_size=1) if s3 else None
        ports = world.ports
        if s3:
            transport = ModelTransport(bucket)
            ports = replace(ports, states=S3UnitStates(transport), receipts=S3TerminalReceipts(transport))
            for record in world.states.values():
                ports.states.write(record)
        return world, ports, bucket, candidate

    def snapshot(self, world, ports):
        return (dict(world.stable),
                tuple(ports.states.read(DEV, name) for unit in (GO, PY) for name in unit.unit.members),
                tuple(ports.receipts.read(DEV, unit, OP) for unit in (GO, PY)),
                tuple(ports.receipts.evidence(DEV, unit, OP) for unit in (GO, PY)))

    def test_success_and_each_local_python_failure_match_the_application_fakes(self):
        for fault in ('none', 'trust', 'lost_stable_write'):
            results = []
            for s3 in (False, True):
                with self.subTest(fault=fault, s3=s3):
                    world, ports, bucket, candidate = self.arrangement(s3)
                    plan = plan_promotion(ports, DEV, OP)
                    if fault == 'trust':
                        world.gate_failures['python3-14', Gate.TRUST] = 'Untrusted Python.'
                    elif fault == 'lost_stable_write':
                        world.lost_writes.add('python3-14')
                    report = execute_promotion(ports, plan, context())
                    self.assertEqual(report.attempt, Attempt.CONCLUDED)
                    self.assertIsNone(report.cause)
                    self.assertEqual(report.unit(GO).outcome, UnitOutcome.PROMOTED)
                    self.assertEqual(report.unit(PY).outcome == UnitOutcome.PROMOTED, fault == 'none')
                    results.append((report, self.snapshot(world, ports)))
            self.assertEqual(results[0], results[1], fault)

    def test_indeterminate_python_readback_ends_the_attempt_without_a_terminal_receipt(self):
        results = []
        for s3 in (False, True):
            with self.subTest(s3=s3):
                world, ports, bucket, candidate = self.arrangement(s3)
                plan = plan_promotion(ports, DEV, OP)
                world.fail('ImageRegistry.read_stable', Indeterminate('Python readback unknown.'),
                           when=lambda env, artifact: artifact == 'python3-14'
                           and world.written('python3-14'), times=READ_BACK_ATTEMPTS)
                report = execute_promotion(ports, plan, context())
                # Go finishes first; attempt/cause prove the stop, rather than
                # treating its earlier success as evidence of continuation.
                self.assertEqual(report.attempt, Attempt.ENDED)
                self.assertEqual(report.cause, EndCause.PORT_ERROR)
                self.assertEqual(report.unit(GO).outcome, UnitOutcome.PROMOTED)
                self.assertEqual(report.unit(PY).outcome, UnitOutcome.UNRESOLVED)
                self.assertFalse(report.aggregate_ready)
                self.assertEqual(world.faults[-1].times, 0)
                self.assertIsNone(ports.receipts.read(DEV, PY, OP))
                self.assertEqual(ports.receipts.evidence(DEV, PY, OP), ())
                self.assertTrue(ports.states.read(DEV, 'python3-14').held)
                self.assertEqual(sum(call[0] == 'ImageRegistry.write_stable'
                                     and call[2].artifact == 'python3-14'
                                     for call in world.calls), 1)
                results.append((report, self.snapshot(world, ports)))
        self.assertEqual(results[0], results[1])

    def test_success_preserves_hold_registry_receipt_final_state_order_in_public_versions(self):
        world, ports, bucket, candidate = self.arrangement(True)
        actual_states, actual_receipts, actual_registry = ports.states, ports.receipts, ports.registry
        order = []

        def write_state(record):
            actual_states.write(record)
            order.append(('state', record))

        def create_receipt(record):
            outcome = actual_receipts.create(record)
            order.append(('receipt', record))
            return outcome

        def write_stable(environment, image):
            unit = next(unit for unit in (GO, PY) if image.artifact in unit.unit.members)
            for name in unit.unit.members:
                observed = actual_states.read(DEV, name)
                self.assertTrue(observed.held)
                self.assertEqual(observed.hold.operation, OP)
                self.assertEqual(observed.hold.pending, candidate.ref)
            order.append(('registry', image.artifact))
            return actual_registry.write_stable(environment, image)

        states = Mock(spec=S3UnitStates, wraps=actual_states)
        states.write.side_effect = write_state
        receipts = Mock(spec=S3TerminalReceipts, wraps=actual_receipts)
        receipts.create.side_effect = create_receipt
        registry = Mock(spec=type(actual_registry), wraps=actual_registry)
        registry.write_stable.side_effect = write_stable
        ports = replace(ports, states=states, receipts=receipts, registry=registry)
        report = execute_promotion(ports, plan_promotion(ports, DEV, OP), context())
        self.assertEqual(report.promoted, (GO, PY))
        for unit in (GO, PY):
            first_registry = min(i for i, (kind, value) in enumerate(order)
                                 if kind == 'registry' and value in unit.unit.members)
            receipt_index = next(i for i, (kind, value) in enumerate(order)
                                 if kind == 'receipt' and value.unit == unit)
            for name in unit.unit.members:
                held_index = next(i for i, (kind, value) in enumerate(order)
                                  if kind == 'state' and value.artifact == name and value.held)
                final_index = next(i for i, (kind, value) in enumerate(order)
                                   if kind == 'state' and value.artifact == name and not value.held)
                self.assertLess(held_index, first_registry)
                self.assertLess(receipt_index, final_index)
                stored = versions(bucket, f'v2/DEV/state/{name}.json')
                history = [decode_state(row[3]) for row in reversed(stored)]
                self.assertEqual(len(history), 3)
                self.assertFalse(history[0].held)
                self.assertTrue(history[1].held)
                self.assertFalse(history[2].held)
                self.assertEqual(history[1].current, history[0].current)
                self.assertEqual(history[2].current, candidate.ref)

    def test_inspect_and_repair_after_lost_event_response_match_fake_semantics(self):
        for applied in (False, True):
            results = []
            for s3 in (False, True):
                with self.subTest(applied=applied, s3=s3):
                    world, ports, bucket, candidate = self.arrangement(s3)
                    if s3:
                        bucket.fail('put_object', WriteResponseLost(False), after=applied,
                                    when=lambda key, *_: '/evidence/' in key)
                    else:
                        world.fail('TerminalReceipts.record', Indeterminate('Event response lost.'), after=applied)
                    report = execute_promotion(ports, plan_promotion(ports, DEV, OP), context())
                    self.assertEqual(report.unit(GO).outcome, UnitOutcome.UNRESOLVED)
                    self.assertEqual(report.unit(GO).receipt.status, TerminalStatus.PROMOTED)
                    before = versions(bucket) if s3 else self.snapshot(world, ports)
                    inspected = reconcile_operation(ports, DEV, op_id=OP)
                    self.assertEqual(versions(bucket) if s3 else self.snapshot(world, ports), before)
                    repair_context = context(op_id=OperationId.parse('op-promote-r900-a1'))
                    repaired = reconcile_operation(ports, DEV, op_id=OP, mode=ReconcileMode.REPAIR,
                                                   context=repair_context)
                    if not applied:
                        self.assertEqual(repaired[0].unit(GO).classification, ReconcileClass.PROMOTED_INCOMPLETE)
                        self.assertTrue(all(ports.states.read(DEV, name).held for name in GO.unit.members))
                        repaired_again = reconcile_operation(ports, DEV, op_id=OP, mode=ReconcileMode.REPAIR,
                                                             context=repair_context)
                    else:
                        repaired_again = repaired
                    self.assertEqual(repaired_again[0].unit(GO).classification, ReconcileClass.COMPLETE)
                    signature = lambda groups: tuple((group.op_id, group.release,
                        tuple((u.unit, u.classification, u.repaired, u.unconfirmed, u.evidence) for u in group.units))
                        for group in groups)
                    results.append(((report.cause, tuple((u.unit, u.outcome, u.phase, u.receipt,
                                                         u.confirmed, u.unknown, u.holds) for u in report.units)),
                                    signature(inspected), signature(repaired), signature(repaired_again),
                                    self.snapshot(world, ports)))
            self.assertEqual(results[0], results[1])


if __name__ == '__main__':
    unittest.main()
