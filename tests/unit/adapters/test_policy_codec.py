"""Matrices L, P, I and Q of CL-08 §11.2 to §11.5: the strict reading of the policy files.

Every refused row checks the exception class and the exact ``code``, ``name`` and
``field``; every accepted row checks the value returned. Invalid documents are made from
the valid ones with one change, unless the row says otherwise. Rows that go beyond the
matrix (edges of the limits and the order of the checks) are marked ``edge``.

The V1 files of P20 and Q12 are embedded byte for byte. The V1 file of I13 cannot be: the public
tree may not carry its original text, so ``V1_SIGNING_IDENTITIES`` is a sanitized structural
projection (same keys and layout, one name replaced) and is not the I13 attestation object. The
historical object is identified only by ``HISTORICAL_SIGNING_IDENTITIES`` (size and SHA-256 of the
V1 bytes at the commit below); its byte-for-byte reading, ``MISSING_FIELD`` at ``/policy``, was
done when CL-08 was accepted and is not repeatable from this tree. Provenance:
repository ``alric-corp/alric-containers-image-base`` (V1), commit
``87e59b4f2b5a5a55fa3d23da1cfcd76ab516ee0f``, read with ``git show 87e59b4:<path>``;
``V1_SHA256`` holds the SHA-256 of those bytes, which ``test_v1_fixtures_are_the_v1_bytes``
checks. They carry no credential, token, signed URL or request id.
"""
from datetime import date, datetime, timedelta, timezone
import hashlib
import json
import unittest
from unittest import mock

from distroless_factory.adapters.file_policies import (
    PRODUCERS_FILE, QUARANTINE_FILE, FilePolicies,
)
from distroless_factory.adapters.policy_codec import (
    AUTHOR_LIMIT, MAX_INTEGER_DIGITS, MAX_NESTING, MAX_PRODUCER_ID, REASON_LIMIT, SCHEMA_VERSION,
    PolicyConfigurationError, PolicyErrorCode, QuarantineEntry, decode_producers, decode_promotion,
    decode_quarantine,
)
from distroless_factory.catalog.units import canonical_units
from distroless_factory.lifecycle.identity import ProducerIdentity, UnitId
from distroless_factory.lifecycle.model import Environment, PromotionPolicy
from tests.unit.adapters.policy_sources import (
    DEV_DOCUMENT, DEV_FILE, HOM_DOCUMENT, HOM_FILE, INITIAL_DOCUMENTS, INITIAL_SHA256, INITIAL_SIZES,
    PRODUCERS_DOCUMENT, QUARANTINE_DOCUMENT, MemoryPolicySource, dumps,
)

C = PolicyErrorCode
DEV, HOM = Environment.DEV, Environment.HOM
GO, PY = UnitId('go1-26'), UnitId('python3-14')
V2 = ProducerIdentity('alric-corp/alric-containers-image-base-v2', 1424800881, 178685987)
ALL_UNITS = tuple(unit.unit_id for unit in canonical_units())

V1_PROMOTE_DEV = (
    b'{\n  "schema_version": 1,\n  "enabled": true,\n  "frameworks": [\n    "go1-26",\n'
    b'    "go1-26-dev"\n  ],\n  "soak_hours": 0\n}\n'
)
V1_SIGNING_IDENTITIES = (
    b'{\n  "alric-corp/alric-containers-image-base": {\n    "repository_id": "1360616627",\n'
    b'    "owner_id": "178685987",\n'
    b'    "previous_names": ["alric-corp/legacy-containers-image-base"]\n  }\n}\n'
)
# I13 attestation object (V1 bytes at 87e59b4, not embedded): 186 bytes. The projection above has 184.
HISTORICAL_SIGNING_IDENTITIES = (186, '5508743312b4eab994edf595bde3481d7596ccf5109cd73795874d5a28fe2f91')
V1_PROMOTION_QUARANTINE = (
    b'{\n  "_comment": "M15: digests retirados de \'stable\' por recover-stable.yml. Sem uma entrada '
    b'aqui, o pr\xc3\xb3ximo ciclo de promo\xc3\xa7\xc3\xa3o selecionaria de novo o build mais recente '
    b'por timestamp, desfazendo a recupera\xc3\xa7\xc3\xa3o. Cada entrada some quando um build mais novo '
    b'E aprovado \xc3\xa9 promovido de verdade (nesse ponto o timestamp de \'stable\' j\xc3\xa1 '
    b'avan\xc3\xa7a e a exclus\xc3\xa3o expl\xc3\xadcita deixa de ser necess\xc3\xa1ria) \xe2\x80\x94 '
    b'remover a entrada nesse momento, via PR normal.",\n  "image-base-go1-26": [\n    {\n'
    b'      "digest": "sha256:b2e2422f6dd093a056e272a76dc21305f0d21c1862f8ca265e57fa5ce3203240",\n'
    b'      "reason": "recupera\xc3\xa7\xc3\xa3o: Teste real M15: simula\xc3\xa7\xc3\xa3o de rollback para '
    b'validar o runbook de recupera\xc3\xa7\xc3\xa3o",\n      "added_by": "TomasAlric",\n'
    b'      "added_at": "2026-09-09T21:20:34Z"\n    }\n  ]\n}\n'
)
V1_SHA256 = {
    'policies/pipeline/promote-dev.json':
        (V1_PROMOTE_DEV, '116901c35757805312839215d474a9c78d424d03b4fb15aa803d41fb7f1238a7'),
    'policies/release/signing-identities.json':
        (V1_SIGNING_IDENTITIES, 'b3557706dd19cbb11f262fe2fd05b0cb821bcbe98d287ea6831e5bb5c9ab3c7c'),
    'policies/release/promotion-quarantine.json':
        (V1_PROMOTION_QUARANTINE, 'a9f6c2579b6d1e4e9b5e2bf2e9d4f1c9bee186f36c459b7262b4493b99c63a1e'),
}

DECODERS = {
    DEV_FILE: lambda content: decode_promotion(DEV_FILE, DEV, content),
    HOM_FILE: lambda content: decode_promotion(HOM_FILE, HOM, content),
    PRODUCERS_FILE: lambda content: decode_producers(PRODUCERS_FILE, content),
    QUARANTINE_FILE: lambda content: decode_quarantine(QUARANTINE_FILE, content),
}
EXPECTED = {
    DEV_FILE: PromotionPolicy(DEV, True, (GO, PY), timedelta(0)),
    HOM_FILE: PromotionPolicy(HOM, False, (), timedelta(0)),   # six hours until D51 (#233)
    PRODUCERS_FILE: (V2,),
    QUARANTINE_FILE: (),
}
TOP_FIELDS = {
    DEV_FILE: ('policy', 'schema_version', 'environment', 'enabled', 'units', 'soak_hours'),
    HOM_FILE: ('policy', 'schema_version', 'environment', 'enabled', 'units', 'soak_hours'),
    PRODUCERS_FILE: ('policy', 'schema_version', 'producers'),
    QUARANTINE_FILE: ('policy', 'schema_version', 'entries'),
}
KINDS = {DEV_FILE: 'promotion', HOM_FILE: 'promotion', PRODUCERS_FILE: 'producers',
         QUARANTINE_FILE: 'quarantine'}

DIGEST_A = 'sha256:' + 'a' * 64
DIGEST_B = 'sha256:' + 'b' * 64
EXAMPLE_REASON = 'regressão confirmada no openssl desta imagem; substituta em preparação'


def first(content, old, new):
    """``content`` with the first ``old`` replaced: one change to a valid document."""
    if old not in content:
        raise AssertionError(f'{old!r} not in the document')
    return content.replace(old, new, 1)


def with_top(content, member):
    """``content`` with ``member`` (bytes such as ``b'"x": 1'``) as the first top-level member."""
    return first(content, b'{\n', b'{\n  ' + member + b',\n')


def edited(content, **changes):
    """The document with top-level fields changed; ``None`` values in ``drop`` remove fields."""
    value = json.loads(content)
    for name in changes.pop('drop', ()):
        del value[name]
    value.update(changes)
    return dumps(value)


def unit_item(unit, members=None):
    return {'unit': unit, 'members': list(UnitId(unit).unit.members) if members is None else members}


def dev(**changes):
    return edited(DEV_DOCUMENT, **changes)


def hom(**changes):
    return edited(HOM_DOCUMENT, **changes)


def producer(**changes):
    return {'repository': V2.repository, 'repository_id': V2.repository_id, 'owner_id': V2.owner_id, **changes}


def producers(*items):
    return edited(PRODUCERS_DOCUMENT, producers=list(items))


def entry(**changes):
    return {'digest': DIGEST_A, 'reason': EXAMPLE_REASON, 'author': 'owner', 'date': '2026-10-23', **changes}


def quarantine(*items):
    return edited(QUARANTINE_DOCUMENT, entries=list(items))


class PolicyCase(unittest.TestCase):
    def refused(self, decode, content, code, field, name):
        with self.assertRaises(PolicyConfigurationError) as caught:
            decode(content)
        error = caught.exception
        self.assertIs(type(error), PolicyConfigurationError)
        self.assertEqual((error.code, error.name, error.field), (code, name, field), str(error))
        self.assertTrue(error.detail)
        return error

    def refused_in_every_file(self, change, code, field=''):
        """Run one row of matrix L on each of the four decoders."""
        for name, document in INITIAL_DOCUMENTS.items():
            for content in change(name, document):
                with self.subTest(file=name, content=content[:80]):
                    self.refused(DECODERS[name], content, code, field(name) if callable(field) else field, name)

    def dev_refused(self, content, code, field):
        return self.refused(DECODERS[DEV_FILE], content, code, field, DEV_FILE)

    def hom_refused(self, content, code, field):
        return self.refused(DECODERS[HOM_FILE], content, code, field, HOM_FILE)

    def producers_refused(self, content, code, field):
        return self.refused(DECODERS[PRODUCERS_FILE], content, code, field, PRODUCERS_FILE)

    def quarantine_refused(self, content, code, field):
        return self.refused(DECODERS[QUARANTINE_FILE], content, code, field, QUARANTINE_FILE)


class ContractSurfaceTests(PolicyCase):
    def test_constants_of_section_3(self):
        self.assertEqual((SCHEMA_VERSION, MAX_NESTING, MAX_INTEGER_DIGITS, MAX_PRODUCER_ID, REASON_LIMIT,
                          AUTHOR_LIMIT), (1, 8, 16, 2 ** 53 - 1, 1000, 100))
        self.assertEqual(len(str(MAX_PRODUCER_ID)), MAX_INTEGER_DIGITS)

    def test_the_26_codes_of_section_4_4_in_order(self):
        self.assertEqual([code.value for code in PolicyErrorCode], [
            'MISSING_FILE', 'NOT_A_REGULAR_FILE', 'UNREADABLE_FILE', 'FILE_TOO_LARGE', 'INVALID_ENCODING',
            'INVALID_JSON', 'DUPLICATE_PROPERTY', 'INVALID_NUMBER', 'WRONG_TYPE', 'UNKNOWN_FIELD',
            'MISSING_FIELD', 'WRONG_SCHEMA', 'ENVIRONMENT_MISMATCH', 'UNKNOWN_UNIT', 'UNIT_MEMBERS',
            'DUPLICATE_UNIT', 'UNIT_ORDER', 'EMPTY_SCOPE', 'SOAK_OUT_OF_RANGE', 'EMPTY_PRODUCERS',
            'INVALID_PRODUCER', 'DUPLICATE_PRODUCER', 'INVALID_DIGEST', 'DUPLICATE_DIGEST', 'INVALID_TEXT',
            'INVALID_DATE'])
        self.assertTrue(all(code.value == code.name for code in PolicyErrorCode))

    def test_caller_defects_are_type_errors(self):
        for call in (lambda: decode_promotion(DEV_FILE, 'DEV', DEV_DOCUMENT),
                     lambda: decode_promotion(DEV_FILE, None, DEV_DOCUMENT),
                     lambda: decode_promotion(DEV_FILE, DEV, DEV_DOCUMENT.decode()),
                     lambda: decode_producers(PRODUCERS_FILE, bytearray(PRODUCERS_DOCUMENT)),
                     lambda: decode_quarantine(QUARANTINE_FILE, memoryview(QUARANTINE_DOCUMENT)),
                     lambda: decode_quarantine(None, QUARANTINE_DOCUMENT)):
            with self.subTest(call=call):
                with self.assertRaises(TypeError):
                    call()

    def test_the_name_only_identifies_the_file(self):
        error = self.refused(lambda content: decode_producers('any name', content), b'', C.INVALID_JSON, '',
                             'any name')
        self.assertTrue(str(error).startswith('any name: INVALID_JSON: '))

    def test_initial_documents_have_the_contract_sizes_and_digests(self):
        for name, content in INITIAL_DOCUMENTS.items():
            with self.subTest(file=name):
                self.assertEqual(len(content), INITIAL_SIZES[name])
                self.assertEqual(hashlib.sha256(content).hexdigest(), INITIAL_SHA256[name])

    def test_v1_fixtures_are_the_v1_bytes(self):
        # The signing-identities entry is the sanitized projection (see the module docstring), so
        # its digest is the projection's own; the I13 object is not reproduced here.
        for path, (content, digest) in V1_SHA256.items():
            with self.subTest(path=path):
                self.assertEqual(hashlib.sha256(content).hexdigest(), digest)

    def test_the_signing_identities_projection_is_not_the_historical_i13_object(self):
        size, digest = HISTORICAL_SIGNING_IDENTITIES
        self.assertNotEqual(len(V1_SIGNING_IDENTITIES), size)
        self.assertNotEqual(hashlib.sha256(V1_SIGNING_IDENTITIES).hexdigest(), digest)


class MatrixLTests(PolicyCase):
    """L01 to L16, each on the four decoders."""

    def test_l01_the_initial_documents_are_accepted(self):
        for name, content in INITIAL_DOCUMENTS.items():
            with self.subTest(file=name):
                self.assertEqual(DECODERS[name](content), EXPECTED[name])

    def test_l02_formatting_never_changes_the_values(self):
        for name, content in INITIAL_DOCUMENTS.items():
            variants = {
                'crlf': content.replace(b'\n', b'\r\n'),
                'cr': content.replace(b'\n', b'\r'),
                'tabs': content.replace(b'  ', b'\t'),
                'no final newline': content.rstrip(b'\n'),
                'one line': content.replace(b'\n', b''),
                'compact': json.dumps(json.loads(content), separators=(',', ':')).encode(),
                'all at once': content.replace(b'  ', b'\t').replace(b'\n', b'\r\n').rstrip(b'\r\n'),
            }
            for label, variant in variants.items():
                with self.subTest(file=name, variant=label):
                    self.assertNotEqual(variant, content)
                    self.assertEqual(DECODERS[name](variant), EXPECTED[name])

    def test_l03_byte_order_mark(self):
        self.refused_in_every_file(lambda name, content: [b'\xef\xbb\xbf' + content], C.INVALID_ENCODING)

    def test_l04_bytes_that_are_not_strict_utf8(self):
        utf16, utf32 = 'x'.encode('utf-16'), 'x'.encode('utf-32')
        self.assertEqual((utf16[:2], utf32[:4]), (b'\xff\xfe', b'\xff\xfe\x00\x00'))  # this machine
        self.refused_in_every_file(lambda name, content: [
            first(content, b'"policy": "', b'"policy": "\xff'),
            first(content, b'"policy": "', b'"policy": "\xed\xa0\x80'),   # a surrogate encoded in UTF-8
            first(content, b'"policy": "', b'"policy": "\xc0\xaf'),       # edge: overlong encoding
            content.decode('utf-8').encode('utf-16'),
            content.decode('utf-8').encode('utf-32'),
        ], C.INVALID_ENCODING)

    def test_l05_escaped_surrogates_in_a_text_and_in_a_property_name(self):
        self.refused_in_every_file(lambda name, content: [
            first(content, b'"policy": "', b'"policy": "\\ud800'),
            first(content, b'"policy": "', b'"policy": "\\udfff'),
            first(content, b'"policy"', b'"\\ud800policy"'),
            with_top(content, b'"x": ["\\udc00"]'),
        ], C.INVALID_ENCODING)

    def test_l06_invalid_json(self):
        self.refused_in_every_file(lambda name, content: [
            b'',
            b' \r\n\t',
            b'{} {}',
            content + b'{}',
            first(content, b'\n}', b',\n}'),
            first(content, b'"policy"', b"'policy'"),
            first(content, b'{\n', b'{\n  // comment\n'),
            first(content, b'"policy": "', b'"policy": "\t'),
            content.decode('utf-8').encode('utf-16-le'),
        ], C.INVALID_JSON)

    def test_l06_the_detail_gives_line_and_column(self):
        error = self.dev_refused(first(DEV_DOCUMENT, b'\n}', b',\n}'), C.INVALID_JSON, '')
        self.assertRegex(error.detail, r'line [0-9]+, column [0-9]+')   # the position differs by version
        self.assertIsInstance(error.__cause__, json.JSONDecodeError)

    def test_l07_too_deep(self):
        self.refused_in_every_file(lambda name, content: [
            b'[' * 9 + b']' * 9,
            b'[' * 100_000 + b']' * 100_000,
            b'{"a":' * 100_000 + b'1' + b'}' * 100_000,
            with_top(content, b'"x": ' + b'[' * 8 + b']' * 8),
            with_top(content, b'"x": ' + b'[' * 100_000 + b']' * 100_000),
        ], C.INVALID_JSON)

    def test_l07_edge_eight_levels_pass_the_depth_check(self):
        # 1 (top) + 7 lists = 8: the depth check lets it through, the schema refuses the field.
        self.refused_in_every_file(lambda name, content: [with_top(content, b'"x": ' + b'[' * 7 + b']' * 7)],
                                   C.UNKNOWN_FIELD)

    def test_l08_repeated_property(self):
        self.refused_in_every_file(lambda name, content: [
            with_top(content, b'"schema_version": 1'),
            with_top(content, b'"x": {"a": 1, "a": 1}'),
            with_top(content, b'"x": [{"a": 1, "b": 2, "a": 1}]'),
        ], C.DUPLICATE_PROPERTY)
        self.dev_refused(first(DEV_DOCUMENT, b'{"unit": "go1-26", ', b'{"unit": "go1-26", "unit": "go1-26", '),
                         C.DUPLICATE_PROPERTY, '')
        self.producers_refused(first(PRODUCERS_DOCUMENT, b'      "owner_id": 178685987\n',
                                     b'      "owner_id": 178685987,\n      "owner_id": 178685987\n'),
                               C.DUPLICATE_PROPERTY, '')

    def test_l09_numbers_that_are_not_json_integers(self):
        literals = (b'NaN', b'Infinity', b'-Infinity', b'1.0', b'1e1', b'1E1', b'1e+1', b'-1.5',
                    b'1' * 17, b'-' + b'1' * 17, b'9' * 400)
        self.refused_in_every_file(lambda name, content: [
            *(first(content, b'"schema_version": 1', b'"schema_version": ' + literal) for literal in literals),
            *(with_top(content, b'"x": [{"y": ' + literal + b'}]') for literal in literals),
        ], C.INVALID_NUMBER)

    def test_l09_edge_sixteen_digits_pass_the_number_check(self):
        self.refused_in_every_file(lambda name, content: [
            first(content, b'"schema_version": 1', b'"schema_version": ' + b'1' * 16),
            first(content, b'"schema_version": 1', b'"schema_version": -' + b'1' * 16),
        ], C.WRONG_SCHEMA, '/schema_version')

    def test_l10_the_top_is_not_an_object(self):
        self.refused_in_every_file(lambda name, content: [b'[]', b'"x"', b'1', b'null', b'true'], C.WRONG_TYPE)

    def test_l11_without_policy(self):
        self.refused_in_every_file(lambda name, content: [edited(content, drop=('policy',))],
                                   C.MISSING_FIELD, '/policy')

    def test_l12_policy_of_another_file_or_not_text(self):
        def other_kinds(name, content):
            return [edited(content, policy=kind) for kind in ('promotion', 'producers', 'quarantine', '',
                                                              'Promotion', 'PROMOTION') if kind != KINDS[name]]
        self.refused_in_every_file(other_kinds, C.WRONG_SCHEMA, '/policy')
        for name in INITIAL_DOCUMENTS:          # a file put in the place of another (arquivo trocado)
            for other, content in INITIAL_DOCUMENTS.items():
                if KINDS[other] != KINDS[name]:
                    with self.subTest(file=name, content_of=other):
                        self.refused(DECODERS[name], content, C.WRONG_SCHEMA, '/policy', name)
        self.refused_in_every_file(lambda name, content: [edited(content, policy=1), edited(content, policy=[])],
                                   C.WRONG_TYPE, '/policy')

    def test_l13_schema_version(self):
        self.refused_in_every_file(lambda name, content: [edited(content, schema_version=value)
                                                          for value in (2, 0, -1)],
                                   C.WRONG_SCHEMA, '/schema_version')
        self.refused_in_every_file(lambda name, content: [edited(content, schema_version=value)
                                                          for value in (True, False, '1', [1])],
                                   C.WRONG_TYPE, '/schema_version')
        self.refused_in_every_file(lambda name, content: [edited(content, drop=('schema_version',))],
                                   C.MISSING_FIELD, '/schema_version')

    def test_l14_unknown_top_field(self):
        self.refused_in_every_file(lambda name, content: [
            edited(content, comment='x'),
            edited(content, _comment='x'),
            edited(content, a=1, b=2),
            edited(content, x=1, drop=(TOP_FIELDS[name][-1],)),  # edge: unknown comes before missing
        ], C.UNKNOWN_FIELD)

    def test_l15_every_required_top_field_missing(self):
        for name, content in INITIAL_DOCUMENTS.items():
            for field in TOP_FIELDS[name]:
                with self.subTest(file=name, field=field):
                    self.refused(DECODERS[name], edited(content, drop=(field,)), C.MISSING_FIELD, f'/{field}', name)
            with self.subTest(file=name, edge='two missing, the first in schema order'):
                self.refused(DECODERS[name], edited(content, drop=TOP_FIELDS[name][-2:]), C.MISSING_FIELD,
                             f'/{TOP_FIELDS[name][-2]}', name)

    def test_l16_null_in_every_field(self):
        for name, content in INITIAL_DOCUMENTS.items():
            for field in TOP_FIELDS[name]:
                with self.subTest(file=name, field=field):
                    self.refused(DECODERS[name], edited(content, **{field: None}), C.WRONG_TYPE, f'/{field}', name)


class MatrixPTests(PolicyCase):
    """P01 to P22: promotion/<ENV>.json."""

    def test_p01_dev_initial(self):
        self.assertEqual(decode_promotion(DEV_FILE, DEV, DEV_DOCUMENT),
                         PromotionPolicy(DEV, True, (GO, PY), timedelta(0)))

    def test_p02_hom_enabled_with_go_and_soak_6(self):
        policy = decode_promotion(HOM_FILE, HOM, hom(enabled=True, units=[unit_item('go1-26')], soak_hours=6))
        self.assertEqual(policy, PromotionPolicy(HOM, True, (GO,), timedelta(hours=6)))

    def test_p03_hom_initial(self):
        # The HOM document of the contract has no soak since D51 (#233): disabled, no unit, soak 0.
        self.assertEqual(decode_promotion(HOM_FILE, HOM, HOM_DOCUMENT),
                         PromotionPolicy(HOM, False, (), timedelta(0)))

    def test_p04_disabling_keeps_the_scope(self):
        self.assertEqual(decode_promotion(DEV_FILE, DEV, dev(enabled=False)),
                         PromotionPolicy(DEV, False, (GO, PY), timedelta(0)))

    def test_p05_all_nine_units_and_the_exact_ceiling(self):
        items = [unit_item(unit) for unit in ALL_UNITS]
        self.assertEqual(len(items), 12)   # twelve since D11 (#211); the name keeps the ID of the base
        for environment, make in ((DEV, dev), (HOM, hom)):
            with self.subTest(environment=environment):
                policy = decode_promotion(f'promotion/{environment}.json', environment,
                                          make(enabled=True, units=items, soak_hours=8760))
                self.assertEqual(policy.units, tuple(UnitId(unit) for unit in ALL_UNITS))
                self.assertEqual(policy.soak, timedelta(hours=8760))

    def test_p06_incomplete_unit(self):
        self.dev_refused(dev(units=[unit_item('go1-26', ['go1-26']), unit_item('python3-14')]),
                         C.UNIT_MEMBERS, '/units/0/members')

    def test_p07_members_out_of_order_repeated_extra_or_empty(self):
        for index, items in ((0, [unit_item('go1-26', ['go1-26-dev', 'go1-26'])]),
                             (0, [unit_item('go1-26', ['go1-26', 'go1-26', 'go1-26-dev'])]),
                             (1, [unit_item('go1-26'), unit_item('python3-14', ['python3-14'])]),
                             (0, [unit_item('go1-26', [])]),
                             (0, [unit_item('go1-26', ['go1-26', 'go1-26-dev', 'go1-25'])])):
            with self.subTest(items=items):
                self.dev_refused(dev(units=items), C.UNIT_MEMBERS, f'/units/{index}/members')

    def test_p08_member_that_is_not_text(self):
        for members, index in ((['go1-26', 1], 1), ([None, 'go1-26-dev'], 0), ([True, 'go1-26-dev'], 0),
                               ([['go1-26'], 'go1-26-dev'], 0), (['go1-26', {}], 1)):
            with self.subTest(members=members):
                self.dev_refused(dev(units=[unit_item('go1-26', members)]), C.WRONG_TYPE,
                                 f'/units/0/members/{index}')

    def test_p09_units_out_of_canonical_order(self):
        error = self.dev_refused(dev(units=[unit_item('python3-14'), unit_item('go1-26')]), C.UNIT_ORDER,
                                 '/units/1/unit')
        self.assertEqual(str(error), 'promotion/DEV.json#/units/1/unit: UNIT_ORDER: go1-26 is out of canonical order')
        self.dev_refused(dev(units=[unit_item('go1-26'), unit_item('python3-14'), unit_item('java21')]),
                         C.UNIT_ORDER, '/units/2/unit')

    def test_p10_repeated_unit(self):
        self.dev_refused(dev(units=[unit_item('go1-26'), unit_item('go1-26')]), C.DUPLICATE_UNIT, '/units/1/unit')
        # edge: repetition is checked before order
        self.dev_refused(dev(units=[unit_item('go1-26'), unit_item('python3-14'), unit_item('go1-26')]),
                         C.DUPLICATE_UNIT, '/units/2/unit')

    def test_p11_unknown_unit(self):
        for unit in ('go1-24', 'go1-26-dev', 'Go1-26', '', 'go1-26 ', 'python3-14-dev'):
            with self.subTest(unit=unit):
                self.dev_refused(dev(units=[{'unit': unit, 'members': ['go1-26', 'go1-26-dev']}]), C.UNKNOWN_UNIT,
                                 '/units/0/unit')

    def test_p12_empty_scope_on_an_enabled_policy(self):
        self.dev_refused(dev(units=[]), C.EMPTY_SCOPE, '/units')
        self.hom_refused(hom(enabled=True), C.EMPTY_SCOPE, '/units')

    def test_p13_shape_of_units(self):
        self.dev_refused(dev(units={}), C.WRONG_TYPE, '/units')
        self.dev_refused(dev(units=['go1-26']), C.WRONG_TYPE, '/units/0')
        self.dev_refused(dev(units=[{'unit': 'go1-26'}]), C.MISSING_FIELD, '/units/0/members')
        self.dev_refused(dev(units=[{'members': ['go1-26', 'go1-26-dev']}]), C.MISSING_FIELD, '/units/0/unit')
        self.dev_refused(dev(units=[{**unit_item('go1-26'), 'x': 1}]), C.UNKNOWN_FIELD, '/units/0')
        self.dev_refused(dev(units=[unit_item('go1-26'), None]), C.WRONG_TYPE, '/units/1')
        self.dev_refused(dev(units=[{'unit': 26, 'members': []}]), C.WRONG_TYPE, '/units/0/unit')
        self.dev_refused(dev(units=[{'unit': 'go1-26', 'members': 'go1-26'}]), C.WRONG_TYPE, '/units/0/members')

    def test_p14_enabled_is_not_a_boolean(self):
        for value in (1, 0, 'true', 'false', []):
            with self.subTest(value=value):
                self.dev_refused(dev(enabled=value), C.WRONG_TYPE, '/enabled')

    def test_p15_soak_out_of_range_without_overflow(self):
        for make, decode_refused, value in ((dev, self.dev_refused, -1), (hom, self.hom_refused, -1),
                                            (dev, self.dev_refused, 8761), (hom, self.hom_refused, 8761),
                                            (dev, self.dev_refused, 9999999999999999),
                                            (hom, self.hom_refused, -9999999999999999),
                                            (dev, self.dev_refused, MAX_PRODUCER_ID)):
            with self.subTest(make=make.__name__, value=value):
                decode_refused(make(soak_hours=value), C.SOAK_OUT_OF_RANGE, '/soak_hours')

    def test_p15_edge_floors_and_ceiling_are_accepted(self):
        # The floor is zero in both environments since D51 (#233); 5 and 6 were the two sides of the old HOM floor.
        for environment, make, hours in ((DEV, dev, 0), (DEV, dev, 1), (DEV, dev, 8760), (HOM, hom, 0),
                                         (HOM, hom, 1), (HOM, hom, 5), (HOM, hom, 6), (HOM, hom, 7),
                                         (HOM, hom, 8760)):
            with self.subTest(environment=environment, hours=hours):
                policy = decode_promotion(f'promotion/{environment}.json', environment, make(soak_hours=hours))
                self.assertEqual(policy.soak, timedelta(hours=hours))

    def test_p15_hom_enabled_with_one_unit_refuses_minus_one_and_one_above_the_ceiling(self):
        # P3-1 of the review of #233, part A: with the HOM policy ENABLED the range was only seen at 6 (P02)
        # and at 8760 (P05). A codec that skipped the check for an enabled HOM left the refusal to the model's
        # constructor, a ValueError with no code, and no test noticed.
        for value in (-1, 8761):
            with self.subTest(value=value):
                error = self.hom_refused(hom(enabled=True, units=[unit_item('go1-26')], soak_hours=value),
                                         C.SOAK_OUT_OF_RANGE, '/soak_hours')
                self.assertEqual(error.detail, f'soak_hours {value} is outside 0 to 8760 for HOM')

    def test_p15_hom_enabled_with_one_unit_accepts_zero_and_the_exact_ceiling(self):
        for hours in (0, 8760):
            with self.subTest(hours=hours):
                policy = decode_promotion(HOM_FILE, HOM, hom(enabled=True, units=[unit_item('go1-26')],
                                                             soak_hours=hours))
                self.assertEqual(policy, PromotionPolicy(HOM, True, (GO,), timedelta(hours=hours)))

    def test_p15_below_a_floor_of_the_model_the_codec_refuses_by_itself(self):
        # No environment has a floor since D51, so the 0-to-ceiling guard and the comparison with the model's
        # floor accept the same hours today. This holds the second one: were a floor to return, the codec
        # answers SOAK_OUT_OF_RANGE at /soak_hours and does not leave the refusal to the model's constructor.
        with mock.patch.object(Environment, 'minimum_soak', new=property(lambda self: timedelta(hours=6))):
            self.hom_refused(hom(soak_hours=5), C.SOAK_OUT_OF_RANGE, '/soak_hours')
            self.assertEqual(decode_promotion(HOM_FILE, HOM, hom(soak_hours=6)).soak, timedelta(hours=6))
        self.assertEqual(Environment.HOM.minimum_soak, timedelta(0))

    def test_p16_soak_is_not_an_integer(self):
        for value in (True, False, '6', None, [6]):
            with self.subTest(value=value):
                self.dev_refused(dev(soak_hours=value), C.WRONG_TYPE, '/soak_hours')

    def test_p17_soak_with_a_fraction_or_non_finite(self):
        for literal in (b'6.0', b'6.5', b'NaN', b'6e0', b'Infinity'):
            with self.subTest(literal=literal):
                self.hom_refused(first(HOM_DOCUMENT, b'"soak_hours": 0', b'"soak_hours": ' + literal),
                                 C.INVALID_NUMBER, '')

    def test_p18_environment_other_than_the_file_name(self):
        for value in ('HOM', 'dev', 'PROD', ' DEV', 'DEV\n'):
            with self.subTest(value=value):
                self.dev_refused(dev(environment=value), C.ENVIRONMENT_MISMATCH, '/environment')
        self.hom_refused(hom(environment='DEV'), C.ENVIRONMENT_MISMATCH, '/environment')
        self.dev_refused(HOM_DOCUMENT, C.ENVIRONMENT_MISMATCH, '/environment')   # file in the wrong place
        self.hom_refused(DEV_DOCUMENT, C.ENVIRONMENT_MISMATCH, '/environment')
        self.dev_refused(dev(environment=1), C.WRONG_TYPE, '/environment')

    def test_p19_the_floor_holds_even_when_disabled(self):
        # The floor is zero since D51 (#233). What holds with the policy disabled is the whole range.
        self.assertFalse(decode_promotion(HOM_FILE, HOM, HOM_DOCUMENT).enabled)
        for value in (-1, 8761):
            with self.subTest(value=value):
                self.hom_refused(hom(soak_hours=value), C.SOAK_OUT_OF_RANGE, '/soak_hours')
                self.dev_refused(dev(enabled=False, soak_hours=value), C.SOAK_OUT_OF_RANGE, '/soak_hours')
        self.assertEqual(decode_promotion(HOM_FILE, HOM, hom(soak_hours=0)).soak, timedelta(0))

    def test_p19_the_range_is_the_same_with_hom_enabled_and_disabled(self):
        # The other half of P19 (P3-1 of the review of #233, part A): enabling HOM neither opens nor narrows
        # the range. The four edges, with one unit in the scope, give the same answer either way.
        scope = [unit_item('go1-26')]
        for enabled in (True, False):
            for value in (-1, 8761):
                with self.subTest(enabled=enabled, value=value):
                    self.hom_refused(hom(enabled=enabled, units=scope, soak_hours=value), C.SOAK_OUT_OF_RANGE,
                                     '/soak_hours')
            for value in (0, 8760):
                with self.subTest(enabled=enabled, value=value):
                    policy = decode_promotion(HOM_FILE, HOM, hom(enabled=enabled, units=scope, soak_hours=value))
                    self.assertEqual(policy, PromotionPolicy(HOM, enabled, (GO,), timedelta(hours=value)))

    def test_p20_the_v1_promote_dev_file_byte_for_byte(self):
        self.dev_refused(V1_PROMOTE_DEV, C.MISSING_FIELD, '/policy')
        self.hom_refused(V1_PROMOTE_DEV, C.MISSING_FIELD, '/policy')

    def test_p21_minus_zero_soak(self):
        policy = decode_promotion(DEV_FILE, DEV, first(DEV_DOCUMENT, b'"soak_hours": 0', b'"soak_hours": -0'))
        self.assertEqual(policy.soak, timedelta(0))

    def test_p22_eight_levels_in_members(self):
        self.dev_refused(dev(units=[unit_item('go1-26', [[[[['go1-26']]]]])]), C.WRONG_TYPE, '/units/0/members/0')
        self.dev_refused(dev(units=[unit_item('go1-26', [[[[[['go1-26']]]]]])]), C.INVALID_JSON, '')

    def test_edge_order_inside_a_unit(self):
        # unknown field, then the type and value of unit, then members, then repetition and order
        self.dev_refused(dev(units=[{'unit': 'go1-24', 'members': 1, 'x': 0}]), C.UNKNOWN_FIELD, '/units/0')
        self.dev_refused(dev(units=[{'unit': 'go1-24', 'members': 1}]), C.UNKNOWN_UNIT, '/units/0/unit')
        self.dev_refused(dev(units=[{'unit': 'go1-26', 'members': [1]}]), C.WRONG_TYPE, '/units/0/members/0')
        self.dev_refused(dev(units=[unit_item('python3-14'), unit_item('go1-26', ['go1-26'])]),
                         C.UNIT_MEMBERS, '/units/1/members')

    def test_edge_order_of_the_top_fields(self):
        self.dev_refused(dev(environment='HOM', enabled=1), C.ENVIRONMENT_MISMATCH, '/environment')
        self.dev_refused(dev(enabled=1, units={}), C.WRONG_TYPE, '/enabled')
        self.dev_refused(dev(units=[], soak_hours=-1), C.EMPTY_SCOPE, '/units')
        self.dev_refused(dev(units=['x'], soak_hours=-1), C.WRONG_TYPE, '/units/0')


class MatrixITests(PolicyCase):
    """I01 to I14: producers.json."""

    def test_i01_initial(self):
        self.assertEqual(decode_producers(PRODUCERS_FILE, PRODUCERS_DOCUMENT), (V2,))

    def test_i02_two_producers_in_file_order(self):
        other = producer(repository='alric-corp/other', repository_id=7, owner_id=8)
        self.assertEqual(decode_producers(PRODUCERS_FILE, producers(producer(), other)),
                         (V2, ProducerIdentity('alric-corp/other', 7, 8)))
        self.assertEqual(decode_producers(PRODUCERS_FILE, producers(other, producer())),
                         (ProducerIdentity('alric-corp/other', 7, 8), V2))

    def test_i03_id_as_text(self):
        self.producers_refused(producers(producer(repository_id='1424800881')), C.WRONG_TYPE,
                               '/producers/0/repository_id')
        self.producers_refused(producers(producer(owner_id='178685987')), C.WRONG_TYPE, '/producers/0/owner_id')

    def test_i04_id_as_boolean_or_null(self):
        self.producers_refused(producers(producer(owner_id=True)), C.WRONG_TYPE, '/producers/0/owner_id')
        self.producers_refused(producers(producer(repository_id=False)), C.WRONG_TYPE,
                               '/producers/0/repository_id')
        self.producers_refused(producers(producer(owner_id=None)), C.WRONG_TYPE, '/producers/0/owner_id')

    def test_i05_ids_out_of_range(self):
        for field, literal in ((field, literal) for field in ('repository_id', 'owner_id')
                               for literal in (b'0', b'-1', b'-0', b'9007199254740992', b'9999999999999999')):
            original = b'"%s": %d' % (field.encode(), getattr(V2, field))
            with self.subTest(field=field, literal=literal):
                self.producers_refused(first(PRODUCERS_DOCUMENT, original, b'"%s": %s' % (field.encode(), literal)),
                                       C.INVALID_PRODUCER, f'/producers/0/{field}')

    def test_i05_edge_the_limits_are_accepted(self):
        for value in (1, MAX_PRODUCER_ID):
            with self.subTest(value=value):
                self.assertEqual(decode_producers(PRODUCERS_FILE, producers(producer(repository_id=value,
                                                                                     owner_id=value))),
                                 (ProducerIdentity(V2.repository, value, value),))

    def test_i06_id_with_fraction_or_exponent(self):
        for literal in (b'1424800881.0', b'1.4e9', b'14248008810e-1'):
            with self.subTest(literal=literal):
                self.producers_refused(first(PRODUCERS_DOCUMENT, b'1424800881', literal), C.INVALID_NUMBER, '')

    def test_i07_id_with_a_leading_zero(self):
        self.producers_refused(first(PRODUCERS_DOCUMENT, b'1424800881', b'01424800881'), C.INVALID_JSON, '')
        self.producers_refused(first(PRODUCERS_DOCUMENT, b'178685987', b'-0178685987'), C.INVALID_JSON, '')

    def test_i08_previous_names(self):
        self.producers_refused(producers(producer(previous_names=['alric-corp/old'])), C.UNKNOWN_FIELD,
                               '/producers/0')

    def test_i09_alias_with_the_same_repository_id(self):
        self.producers_refused(producers(producer(), producer(repository='alric-corp/renamed')),
                               C.DUPLICATE_PRODUCER, '/producers/1')

    def test_i10_repeated_producer_or_name_in_another_case(self):
        self.producers_refused(producers(producer(), producer()), C.DUPLICATE_PRODUCER, '/producers/1')
        self.producers_refused(producers(producer(), producer(repository=V2.repository.upper(), repository_id=5)),
                               C.DUPLICATE_PRODUCER, '/producers/1')
        other = producer(repository='alric-corp/other', repository_id=7)
        self.producers_refused(producers(producer(), other, producer(repository='Alric-Corp/Other', repository_id=9)),
                               C.DUPLICATE_PRODUCER, '/producers/2')

    def test_i11_repository_that_is_not_owner_name(self):
        for value in ('alric-containers-image-base-v2', 'a/b/c', 'alric corp/x', '', '-x/y',
                      'alric-corp/x\n', '/x', 'x/', 'alric-corp/x y'):
            with self.subTest(value=value):
                self.producers_refused(producers(producer(repository=value)), C.INVALID_PRODUCER,
                                       '/producers/0/repository')

    def test_i12_empty_list(self):
        self.producers_refused(producers(), C.EMPTY_PRODUCERS, '/producers')

    def test_i13_structural_counterproof_of_the_sanitized_v1_signing_identities(self):
        # Not the I13 attestation: that one reads the historical V1 bytes (HISTORICAL_SIGNING_IDENTITIES)
        # and is not repeatable here. This row checks that the V1 shape, without the `producers`
        # list, is refused with MISSING_FIELD at /policy.
        self.producers_refused(V1_SIGNING_IDENTITIES, C.MISSING_FIELD, '/policy')

    def test_i14_one_owner_for_two_producers(self):
        other = producer(repository='alric-corp/other', repository_id=7)
        self.assertEqual(decode_producers(PRODUCERS_FILE, producers(producer(), other)),
                         (V2, ProducerIdentity('alric-corp/other', 7, V2.owner_id)))

    def test_edge_shape_and_order_of_a_producer(self):
        self.producers_refused(edited(PRODUCERS_DOCUMENT, producers={}), C.WRONG_TYPE, '/producers')
        self.producers_refused(producers(V2.repository), C.WRONG_TYPE, '/producers/0')
        self.producers_refused(producers({'repository': V2.repository, 'repository_id': 1}), C.MISSING_FIELD,
                               '/producers/0/owner_id')
        # the type of repository first; then both ids, in order; then the value of repository
        self.producers_refused(producers(producer(repository=1, repository_id=0)), C.WRONG_TYPE,
                               '/producers/0/repository')
        self.producers_refused(producers(producer(repository='', repository_id=0)), C.INVALID_PRODUCER,
                               '/producers/0/repository_id')
        self.producers_refused(producers(producer(repository_id=0, owner_id=True)), C.INVALID_PRODUCER,
                               '/producers/0/repository_id')
        self.producers_refused(producers(producer(repository='', owner_id=0)), C.INVALID_PRODUCER,
                               '/producers/0/owner_id')
        self.producers_refused(producers(producer(), producer(repository='')), C.INVALID_PRODUCER,
                               '/producers/1/repository')


class MatrixQTests(PolicyCase):
    """Q01 to Q14: quarantine.json."""

    def test_q01_initial(self):
        policies = FilePolicies(MemoryPolicySource(INITIAL_DOCUMENTS))
        self.assertEqual(policies.quarantined(), frozenset())
        self.assertEqual(policies.quarantine_entries, ())
        self.assertEqual(decode_quarantine(QUARANTINE_FILE, QUARANTINE_DOCUMENT), ())

    def test_q02_the_example_of_section_7_1(self):
        example = quarantine(entry())
        self.assertIn('regressão'.encode(), example)
        entries = decode_quarantine(QUARANTINE_FILE, example)
        self.assertEqual(entries, (QuarantineEntry(DIGEST_A, EXAMPLE_REASON, 'owner', date(2026, 10, 23)),))
        self.assertIs(type(entries[0].date), date)
        policies = FilePolicies(MemoryPolicySource({**INITIAL_DOCUMENTS, QUARANTINE_FILE: example}))
        self.assertEqual(policies.quarantined(), frozenset({DIGEST_A}))
        self.assertEqual(policies.quarantine_entries, entries)

    def test_q02_edge_text_outside_the_basic_plane(self):
        raw = decode_quarantine(QUARANTINE_FILE, quarantine(entry(reason='emoji \U0001f600')))
        self.assertEqual(raw[0].reason, 'emoji \U0001f600')
        # an escaped surrogate pair is one scalar value, unlike a lone escaped surrogate (L05)
        escaped = first(quarantine(entry()), EXAMPLE_REASON.encode(), b'\\ud83d\\ude00 pair')
        self.assertEqual(decode_quarantine(QUARANTINE_FILE, escaped)[0].reason, '\U0001f600 pair')

    def test_q03_the_same_digest_twice(self):
        self.quarantine_refused(quarantine(entry(), entry(reason='again')), C.DUPLICATE_DIGEST, '/entries/1/digest')
        self.quarantine_refused(quarantine(entry(), entry(digest=DIGEST_B), entry()), C.DUPLICATE_DIGEST,
                                '/entries/2/digest')

    def test_q04_missing_quarantine_file_is_never_an_empty_quarantine(self):
        documents = dict(INITIAL_DOCUMENTS)
        del documents[QUARANTINE_FILE]
        with self.assertRaises(PolicyConfigurationError) as caught:
            FilePolicies(MemoryPolicySource(documents))
        self.assertEqual((caught.exception.code, caught.exception.name, caught.exception.field),
                         (C.MISSING_FILE, QUARANTINE_FILE, ''))

    def test_q05_digest_out_of_form(self):
        for value in ('sha256:' + 'A' * 64, 'sha256:' + 'a' * 63, 'sha512:' + 'a' * 64, 'a' * 64,
                      DIGEST_A + ' ', DIGEST_A + '\n', ' ' + DIGEST_A, 'sha256:' + 'a' * 65, 'sha256:' + 'g' * 64,
                      'SHA256:' + 'a' * 64, ''):
            with self.subTest(value=value):
                self.quarantine_refused(quarantine(entry(digest=value)), C.INVALID_DIGEST, '/entries/0/digest')

    def test_q06_reason_that_is_not_valid_text(self):
        for value in ('', '   ', ' ', ' \t', 'x' * 1001, 'line\nbreak', 'bell\u0007', 'next\u0085line',
                      'del\u007f', 'nul\u0000', 'c1\u009f'):
            with self.subTest(value=value[:20]):
                self.quarantine_refused(quarantine(entry(reason=value)), C.INVALID_TEXT, '/entries/0/reason')
        #   written as an ASCII escape in the file, as the matrix says
        self.quarantine_refused(first(quarantine(entry()), EXAMPLE_REASON.encode(), b'\\u00a0'), C.INVALID_TEXT,
                                '/entries/0/reason')

    def test_q07_author_that_is_not_valid_text(self):
        for value in ('', 'x' * 101, ' ', 'a\tb'):
            with self.subTest(value=value[:20]):
                self.quarantine_refused(quarantine(entry(author=value)), C.INVALID_TEXT, '/entries/0/author')

    def test_q08_exact_limits_are_accepted(self):
        entries = decode_quarantine(QUARANTINE_FILE, quarantine(entry(reason='r' * 1000, author='a' * 100)))
        self.assertEqual((len(entries[0].reason), len(entries[0].author)), (1000, 100))
        entries = decode_quarantine(QUARANTINE_FILE, quarantine(entry(reason='ç' * 1000, author='x')))
        self.assertEqual(len(entries[0].reason), 1000)           # edge: characters, not bytes

    def test_q09_date_out_of_form_or_nonexistent(self):
        for value in ('2026-02-30', '20261023', '2026-W43-5', '2026-10-23T00:00:00Z', '２０２６-１０-２３',
                      '2026-02-29', '2026-13-01', '0000-01-01', '2026-1-01', '2026-10-23\n', ' 2026-10-23', '',
                      '2026/10/23', '٢٠٢٦-١٠-٢٣'):
            with self.subTest(value=value):
                self.quarantine_refused(quarantine(entry(date=value)), C.INVALID_DATE, '/entries/0/date')
        self.quarantine_refused(quarantine(entry(date=20261023)), C.WRONG_TYPE, '/entries/0/date')

    def test_q10_a_future_date_is_accepted(self):
        for value in ('2099-01-01', '2028-02-29', '9999-12-31', '0001-01-01'):
            with self.subTest(value=value):
                self.assertEqual(decode_quarantine(QUARANTINE_FILE, quarantine(entry(date=value)))[0].date,
                                 date.fromisoformat(value))

    def test_q11_an_entry_with_v1_fields(self):
        v1_entry = {'digest': DIGEST_A, 'reason': 'x', 'added_by': 'owner', 'added_at': '2026-09-09T21:20:34Z'}
        self.quarantine_refused(quarantine(v1_entry), C.UNKNOWN_FIELD, '/entries/0')

    def test_q12_the_v1_quarantine_byte_for_byte(self):
        self.quarantine_refused(V1_PROMOTION_QUARANTINE, C.MISSING_FIELD, '/policy')

    def test_q13_brackets_and_escapes_inside_a_text(self):
        reason = '[[[[[[[[[[ "{{{{{{{{{{ \\'
        content = quarantine(entry(reason=reason))
        self.assertIn(b'"[[[[[[[[[[ \\"{{{{{{{{{{ \\\\"', content)
        self.assertEqual(decode_quarantine(QUARANTINE_FILE, content)[0].reason, reason)

    def test_q14_depth_after_a_text_that_ends_in_a_backslash(self):
        self.quarantine_refused(quarantine(entry(reason='fim \\', x=[[[[[[[[]]]]]]]])), C.INVALID_JSON, '')
        self.quarantine_refused(quarantine(entry(reason='fim \\', x=[[[[[]]]]])), C.UNKNOWN_FIELD, '/entries/0')

    def test_edge_shape_and_order_of_an_entry(self):
        self.quarantine_refused(edited(QUARANTINE_DOCUMENT, entries={}), C.WRONG_TYPE, '/entries')
        self.quarantine_refused(quarantine(DIGEST_A), C.WRONG_TYPE, '/entries/0')
        self.quarantine_refused(quarantine({'digest': DIGEST_A, 'reason': 'x', 'author': 'y'}), C.MISSING_FIELD,
                                '/entries/0/date')
        # digest (type, form, repetition), then reason, author and date
        self.quarantine_refused(quarantine(entry(digest=1, reason='')), C.WRONG_TYPE, '/entries/0/digest')
        self.quarantine_refused(quarantine(entry(digest='x', reason='')), C.INVALID_DIGEST, '/entries/0/digest')
        self.quarantine_refused(quarantine(entry(), entry(reason='', author='')), C.DUPLICATE_DIGEST,
                                '/entries/1/digest')
        self.quarantine_refused(quarantine(entry(reason='', author='')), C.INVALID_TEXT, '/entries/0/reason')
        self.quarantine_refused(quarantine(entry(author='', date='x')), C.INVALID_TEXT, '/entries/0/author')
        self.quarantine_refused(quarantine(entry(reason=None)), C.WRONG_TYPE, '/entries/0/reason')

    def test_edge_entries_keep_file_order(self):
        entries = decode_quarantine(QUARANTINE_FILE, quarantine(entry(digest=DIGEST_B), entry()))
        self.assertEqual([item.digest for item in entries], [DIGEST_B, DIGEST_A])

    def test_quarantine_entry_checks_its_own_fields(self):
        valid = dict(digest=DIGEST_A, reason='x', author='owner', date=date(2026, 10, 23))
        QuarantineEntry(**valid)
        for change in (dict(digest=DIGEST_A + '\n'), dict(digest=None), dict(reason=''), dict(reason='a\nb'),
                       dict(author='x' * 101), dict(author=1), dict(date='2026-10-23'),
                       dict(date=datetime(2026, 10, 23, tzinfo=timezone.utc))):
            with self.subTest(change=change):
                with self.assertRaises(ValueError):
                    QuarantineEntry(**{**valid, **change})


if __name__ == '__main__':
    unittest.main()
