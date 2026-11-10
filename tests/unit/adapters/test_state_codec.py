"""CL-07 state vectors and strict input/stored-document boundaries."""
from dataclasses import replace
import hashlib
import json
import unittest

from distroless_factory.adapters.state_codec import decode_state, encode_state
from distroless_factory.catalog.units import catalog_artifacts
from distroless_factory.lifecycle.identity import OperationId, ProducerIdentity, ReleaseId, ReleaseRef
from distroless_factory.lifecycle.model import ArtifactState, Environment, Hold, HoldCause, Watermark
from distroless_factory.lifecycle.ports import RecordIntegrityError

# Published independent byte vectors. S3 uses the ASCII escape required by A.3;
# this is the published 537-byte/hash representation of the accented detail.
S1 = b'{"artifact":"go1-26","current":null,"digest":null,"environment":"DEV","hold":{"cause":"WRITE_IN_PROGRESS","detail":"stable write in progress","operation":"op-promote-r200-a1","pending":{"producer":{"owner_id":10,"repository":"factory/v2","repository_id":101},"release_id":"r100-a1"}},"record":"artifact-state","schema_version":1,"watermark":null}'
S2 = b'{"artifact":"go1-26","current":{"producer":{"owner_id":10,"repository":"factory/v2","repository_id":101},"release_id":"r100-a1"},"digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","environment":"DEV","hold":null,"record":"artifact-state","schema_version":1,"watermark":{"producer":{"owner_id":10,"repository":"factory/v2","repository_id":101},"release_id":"r100-a1"}}'
S3 = rb'{"artifact":"python3-13","current":{"producer":{"owner_id":10,"repository":"factory/v2","repository_id":101},"release_id":"r100-a1"},"digest":"sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","environment":"HOM","hold":{"cause":"POST_RECOVERY","detail":"recovery r100-a1: operador confirmou a regress\u00e3o","operation":"op-recover-r300-a1","pending":null},"record":"artifact-state","schema_version":1,"watermark":{"producer":{"owner_id":10,"repository":"factory/v2","repository_id":101},"release_id":"r150-a2"}}'
REF = ReleaseRef(ProducerIdentity('factory/v2', 101, 10), ReleaseId.parse('r100-a1'))
NEWER = ReleaseRef(REF.producer, ReleaseId.parse('r150-a2'))
OP = OperationId.parse('op-promote-r200-a1')


def held_state():
    return ArtifactState(Environment.DEV, 'go1-26', hold=Hold(
        HoldCause.WRITE_IN_PROGRESS, 'stable write in progress', REF, OP))


def final_state():
    return ArtifactState(Environment.DEV, 'go1-26', REF, 'sha256:' + 'a' * 64, Watermark(REF))


def recovered_state():
    return ArtifactState(Environment.HOM, 'python3-13', REF, 'sha256:' + 'c' * 64,
                         Watermark(NEWER), Hold(HoldCause.POST_RECOVERY,
                         'recovery r100-a1: operador confirmou a regressão',
                         operation=OperationId.parse('op-recover-r300-a1')))


def stored(value):
    """Adversarial document builder; never the oracle for valid encoding."""
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')


class StateVectorTests(unittest.TestCase):
    def check_vector(self, state, vector, length, digest):
        self.assertEqual(len(vector), length)
        self.assertEqual(hashlib.sha256(vector).hexdigest(), digest)
        self.assertEqual(encode_state(state), vector)
        self.assertEqual(decode_state(vector), state)

    def test_s1_held_empty_state(self):
        self.check_vector(held_state(), S1, 346,
                          '6b116c4b1b72583ad0dcef9e274ff405b7fbf7d3da656bca3f90b0691918d7b3')

    def test_s2_final_state(self):
        self.check_vector(final_state(), S2, 399,
                          'dcc7b6f3a9ed74332cb0a7307b38d848afb9c670543953b07708794623e83967')

    def test_s3_recovered_state_with_non_ascii_detail(self):
        self.check_vector(recovered_state(), S3, 537,
                          '4a8da980a80c476d4fc3bf96fade5b1520c4e3cb7e74065cb5d67e09cdf4f7d5')

    def test_empty_states_for_every_environment_and_artifact_roundtrip(self):
        for environment in Environment:
            for artifact in catalog_artifacts():
                state = ArtifactState(environment, artifact)
                with self.subTest(environment=environment, artifact=artifact):
                    self.assertEqual(decode_state(encode_state(state)), state)

    def test_all_hold_causes_and_optional_bindings_roundtrip(self):
        for cause in HoldCause:
            for pending in (None, REF):
                for operation in (None, OP, OperationId.parse('op-recover-r301-a2')):
                    state = replace(final_state(), hold=Hold(cause, 'pause', pending, operation))
                    with self.subTest(cause=cause, pending=pending, operation=operation):
                        self.assertEqual(decode_state(encode_state(state)), state)

    def test_current_watermark_and_pending_keep_independent_producer_identities(self):
        other = ReleaseRef(ProducerIdentity('other/factory', 202, 20), ReleaseId.parse('r2-a3'))
        state = replace(final_state(), watermark=Watermark(other),
                        hold=Hold(HoldCause.INCOMPLETE_OPERATION, 'held', NEWER, OP))
        self.assertEqual(decode_state(encode_state(state)), state)

    def test_scalars_and_distinct_unicode_normalizations_roundtrip(self):
        texts = ('🌍', 'ação', 'á', 'a\u0301', '\U00010000', '\U0010ffff', '\ud7ff', '\ue000')
        bodies = []
        for detail in texts:
            state = replace(held_state(), hold=replace(held_state().hold, detail=detail))
            body = encode_state(state)
            with self.subTest(detail=detail):
                self.assertTrue(body.isascii())
                self.assertEqual(decode_state(body), state)
                self.assertEqual(decode_state(body).hold.detail, detail)
            bodies.append(body)
        self.assertEqual(len(set(bodies)), len(texts))

    def test_control_characters_and_escapes_preserve_exact_text(self):
        detail = 'quote" slash/ backslash\\ \b\f\n\r\t \x00 \x1f \x7f'
        state = replace(held_state(), hold=replace(held_state().hold, detail=detail))
        body = encode_state(state)
        self.assertIn(b'quote\\" slash/ backslash\\\\ \\b\\f\\n\\r\\t \\u0000 \\u001f \\u007f', body)
        self.assertEqual(decode_state(body), state)

    def test_eight_fields_only_no_derived_or_v1_metadata(self):
        self.assertEqual(set(json.loads(encode_state(held_state()))),
                         {'artifact', 'current', 'digest', 'environment', 'hold',
                          'record', 'schema_version', 'watermark'})


class InvalidStateInputTests(unittest.TestCase):
    def test_wrong_record_types_raise_value_error(self):
        for value in (None, {}, b'{}', object(), final_state().hold):
            with self.subTest(value=type(value)), self.assertRaises(ValueError):
                encode_state(value)

    def test_every_surrogate_code_point_is_rejected(self):
        for point in range(0xd800, 0xe000):
            state = replace(held_state(), hold=replace(held_state().hold, detail='x' + chr(point)))
            with self.subTest(point=hex(point)), self.assertRaises(ValueError):
                encode_state(state)

    def test_explicit_surrogate_pair_does_not_alias_valid_emoji(self):
        scalar = replace(held_state(), hold=replace(held_state().hold, detail='🌍'))
        pair = replace(held_state(), hold=replace(held_state().hold, detail='\ud83c\udf0d'))
        self.assertNotEqual(scalar, pair)
        with self.assertRaises(ValueError):
            encode_state(pair)
        self.assertEqual(decode_state(encode_state(scalar)), scalar)

    def test_invalid_mutated_fields_raise_value_error(self):
        for field, value in (('environment', 'DEV'), ('artifact', '../go1-26'), ('current', {}),
                             ('digest', b'sha256:'), ('watermark', REF), ('hold', {})):
            state = final_state()
            object.__setattr__(state, field, value)
            with self.subTest(field=field), self.assertRaises(ValueError):
                encode_state(state)

    def test_invalid_mutated_hold_fields_raise_value_error(self):
        for field, value in (('cause', 'WRITE_IN_PROGRESS'), ('detail', object()),
                             ('pending', {}), ('operation', str(OP))):
            state = held_state()
            object.__setattr__(state.hold, field, value)
            with self.subTest(field=field), self.assertRaises(ValueError):
                encode_state(state)


class InvalidStoredStateTests(unittest.TestCase):
    def assert_invalid(self, bodies):
        for body in bodies:
            with self.subTest(body=repr(body)[:180]), self.assertRaises(RecordIntegrityError):
                decode_state(body)

    def test_type_of_body_and_root_object_are_strict(self):
        self.assert_invalid((None, S1.decode(), bytearray(S1), memoryview(S1),
                             b'null', b'[]', b'1', b'true', b'"state"'))

    def test_top_level_fields_are_closed_and_all_required(self):
        value = json.loads(S1)
        for field in value:
            changed = dict(value)
            del changed[field]
            with self.subTest(missing=field):
                self.assert_invalid((stored(changed),))
        for field in ('extra', 'held', 'updated_at', 'event_key', 'reason'):
            self.assert_invalid((stored({**value, field:None}),))

    def test_nested_fields_are_closed_and_all_required(self):
        paths = (('current',), ('current', 'producer'), ('watermark',),
                 ('watermark', 'producer'), ('hold',), ('hold', 'pending'), ('hold', 'pending', 'producer'))
        base = json.loads(S2)
        base['hold'] = json.loads(S1)['hold']
        for path in paths:
            node = base
            for part in path:
                node = node[part]
            for field in tuple(node) + ('extra',):
                value = json.loads(stored(base))
                target = value
                for part in path:
                    target = target[part]
                if field == 'extra':
                    target[field] = None
                else:
                    del target[field]
                with self.subTest(path=path, field=field):
                    self.assert_invalid((stored(value),))

    def test_schema_version_and_record_type_are_exact(self):
        base = json.loads(S1)
        for version in (None, True, False, '1', 1.0, 0, -1, 2, []):
            self.assert_invalid((stored({**base, 'schema_version':version}),))
        for record in (None, True, 'terminal-receipt', 'ARTIFACT-STATE', [], {}):
            self.assert_invalid((stored({**base, 'record':record}),))

    def test_wrong_environment_artifact_and_digest_are_rejected(self):
        base = json.loads(S2)
        for field, values in (
            ('environment', (None, 'dev', 'PROD', 1, [], {})),
            ('artifact', (None, 'GO1-26', '../go1-26', 'python3-15-dev', 1, [])),
            ('digest', ('sha256:'+'A'*64, 'sha256:'+'a'*63, 'sha512:'+'a'*64, '', True, [], {})),
        ):
            for value in values:
                with self.subTest(field=field, value=value):
                    self.assert_invalid((stored({**base, field:value}),))

    def test_current_and_digest_must_be_set_together(self):
        base = json.loads(S2)
        self.assert_invalid((stored({**base, 'current':None}), stored({**base, 'digest':None})))

    def test_nested_references_and_holds_require_objects(self):
        for field in ('current', 'watermark', 'hold'):
            for value in ('text', 0, True, [], ['x']):
                with self.subTest(field=field, value=value):
                    self.assert_invalid((stored({**json.loads(S2), field:value}),))

    def test_producer_ids_are_positive_integers_without_bool(self):
        for parent in ('current', 'watermark'):
            for field in ('owner_id', 'repository_id'):
                for bad in (True, False, 0, -1, 1.0, '1', None, []):
                    value = json.loads(S2)
                    value[parent]['producer'][field] = bad
                    with self.subTest(parent=parent, field=field, bad=bad):
                        self.assert_invalid((stored(value),))

    def test_release_repository_and_operation_spellings_are_strict(self):
        for field, bad_values in (
            ('release_id', ('r0100-a1', 'r100-a01', 'r0-a1', 'R100-a1', '', 100, None)),
            ('repository', ('factory', '/v2', 'factory/v2/extra', '', None, [])),
        ):
            for bad in bad_values:
                value = json.loads(S2)
                target = value['current'] if field == 'release_id' else value['current']['producer']
                target[field] = bad
                self.assert_invalid((stored(value),))
        for operation in ('op-promote-r0200-a1', 'op-unknown-r200-a1', str(REF.release_id), '', 1, []):
            value = json.loads(S1)
            value['hold']['operation'] = operation
            self.assert_invalid((stored(value),))

    def test_hold_vocabulary_text_and_pending_are_strict(self):
        for field, values in (('cause', ('UNKNOWN', 'write_in_progress', None, 1, [])),
                              ('detail', ('', '  ', None, 1, [], {})),
                              ('pending', ('r100-a1', 1, [], {}))):
            for bad in values:
                value = json.loads(S1)
                value['hold'][field] = bad
                self.assert_invalid((stored(value),))

    def test_duplicate_properties_are_rejected_at_each_level(self):
        bodies = (
            S1.replace(b'"artifact":"go1-26"', b'"artifact":"go1-26","artifact":"go1-26"'),
            S1.replace(b'"cause":"WRITE_IN_PROGRESS"', b'"cause":"WRITE_IN_PROGRESS","cause":"WRITE_IN_PROGRESS"'),
            S1.replace(b'"release_id":"r100-a1"', b'"release_id":"r100-a1","release_id":"r100-a1"'),
            S1.replace(b'"owner_id":10', b'"owner_id":10,"owner_id":10'),
        )
        self.assert_invalid(bodies)

    def test_unpaired_or_reversed_surrogates_are_integrity_errors(self):
        for text in ('\ud800', '\udfff', '\udc00\ud800', '\ud800x\udc00'):
            value = json.loads(S1)
            value['hold']['detail'] = text
            self.assert_invalid((stored(value),))
        self.assert_invalid((S1.replace(b'"hold":', b'"ho\\ud800ld":'),))

    def test_valid_persisted_surrogate_escape_pair_decodes_to_scalar(self):
        value = json.loads(S1)
        value['hold']['detail'] = '🌍'
        body = stored(value)
        self.assertIn(rb'\ud83c\udf0d', body)
        self.assertEqual(decode_state(body).hold.detail, '🌍')
        self.assertEqual(encode_state(decode_state(body)), body)

    def test_noncanonical_bytes_json_numbers_and_escapes_are_rejected(self):
        self.assert_invalid((
            b' '+S1, S1+b'\n', S1.replace(b':', b': ', 1), b'\xef\xbb\xbf'+S1,
            S3.replace(rb'\u00e3', 'ã'.encode()), S1[:-1], S1+b'{}',
            S1.replace(b'"schema_version":1', b'"schema_version":1.0'),
            S1.replace(b'"schema_version":1', b'"schema_version":1e0'),
            S1.replace(b'"schema_version":1', b'"schema_version":01'),
            S1.replace(b'factory/v2', rb'factory\/v2'),
            S3.replace(rb'\u00e3', rb'\u00E3'),
            b'{"schema_version":1,' + S1[1:].replace(b'"schema_version":1,', b''),
            json.dumps(json.loads(S1), sort_keys=False).encode(),
        ))

    def test_non_json_constants_are_rejected(self):
        for constant in (b'NaN', b'Infinity', b'-Infinity'):
            self.assert_invalid((S1.replace(b'"schema_version":1', b'"schema_version":'+constant),))

    def test_decoder_depth_failure_is_an_integrity_error(self):
        self.assert_invalid((b'['*10000+b'0'+b']'*10000,))

    def test_integrity_error_preserves_its_validation_cause(self):
        with self.assertRaises(RecordIntegrityError) as raised:
            decode_state(b'{}')
        self.assertIsInstance(raised.exception.__cause__, ValueError)


if __name__ == '__main__':
    unittest.main()
