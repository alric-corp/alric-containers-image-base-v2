"""Strict reading of the V2 policy files (CL-08 §4 to §7).

Pure: no I/O, no environment, no clock. Each ``decode_*`` takes the exact bytes of one
policy file and either returns the model values or raises ``PolicyConfigurationError``,
stopping at the first problem, in the order of CL-08 §4.2:

1. bytes: strict UTF-8 without BOM, decoded here and never by ``json.loads``;
2. nesting: objects and lists counted outside strings, up to ``MAX_NESTING``;
3. syntax: ``json.loads`` with hooks that refuse repeated properties, non-finite
   numbers, fractions, exponents and integer literals longer than ``MAX_INTEGER_DIGITS``;
4. Unicode scalar values: no surrogate code point in any string, keys included;
5. a JSON object at the top;
6. the discriminator, ``policy`` and then ``schema_version``;
7. unknown fields, then missing fields, of every object;
8. each field in schema order, its JSON type first and then its value.

``field`` is the pointer of the refused value (``/units/1/unit``), empty for steps 1
to 5. The detail text is for people and is not part of the contract.
"""
from dataclasses import dataclass
from datetime import date, timedelta
from enum import StrEnum
import json
import re

from distroless_factory.lifecycle.identity import IdentityError, ProducerIdentity, UnitId
from distroless_factory.lifecycle.model import DIGEST, MAXIMUM_SOAK, Environment, PromotionPolicy

SCHEMA_VERSION = 1
MAX_NESTING = 8                  # objects and lists, counted outside strings
MAX_INTEGER_DIGITS = 16          # digits of a JSON integer literal, sign excluded
MAX_PRODUCER_ID = 2 ** 53 - 1
REASON_LIMIT, AUTHOR_LIMIT = 1000, 100

_BOM = b'\xef\xbb\xbf'
_SURROGATE = re.compile(r'[\ud800-\udfff]')
_CONTROL = re.compile(r'[\x00-\x1f\x7f-\x9f]')
_DATE = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}')
_HOUR = timedelta(hours=1)


class PolicyErrorCode(StrEnum):
    """Why a policy file was refused (CL-08 §4.4). Values are part of the report contract."""

    MISSING_FILE = 'MISSING_FILE'
    NOT_A_REGULAR_FILE = 'NOT_A_REGULAR_FILE'
    UNREADABLE_FILE = 'UNREADABLE_FILE'
    FILE_TOO_LARGE = 'FILE_TOO_LARGE'
    INVALID_ENCODING = 'INVALID_ENCODING'
    INVALID_JSON = 'INVALID_JSON'
    DUPLICATE_PROPERTY = 'DUPLICATE_PROPERTY'
    INVALID_NUMBER = 'INVALID_NUMBER'
    WRONG_TYPE = 'WRONG_TYPE'
    UNKNOWN_FIELD = 'UNKNOWN_FIELD'
    MISSING_FIELD = 'MISSING_FIELD'
    WRONG_SCHEMA = 'WRONG_SCHEMA'
    ENVIRONMENT_MISMATCH = 'ENVIRONMENT_MISMATCH'
    UNKNOWN_UNIT = 'UNKNOWN_UNIT'
    UNIT_MEMBERS = 'UNIT_MEMBERS'
    DUPLICATE_UNIT = 'DUPLICATE_UNIT'
    UNIT_ORDER = 'UNIT_ORDER'
    EMPTY_SCOPE = 'EMPTY_SCOPE'
    SOAK_OUT_OF_RANGE = 'SOAK_OUT_OF_RANGE'
    EMPTY_PRODUCERS = 'EMPTY_PRODUCERS'
    INVALID_PRODUCER = 'INVALID_PRODUCER'
    DUPLICATE_PRODUCER = 'DUPLICATE_PRODUCER'
    INVALID_DIGEST = 'INVALID_DIGEST'
    DUPLICATE_DIGEST = 'DUPLICATE_DIGEST'
    INVALID_TEXT = 'INVALID_TEXT'
    INVALID_DATE = 'INVALID_DATE'


class PolicyConfigurationError(Exception):
    """A policy file cannot be used. Raised before any port call; never a ValueError or a PortError."""

    def __init__(self, code: PolicyErrorCode, name: str, detail: str, field: str = '') -> None:
        if not isinstance(code, PolicyErrorCode):
            raise TypeError(f'code must be a PolicyErrorCode, got {code!r}')
        if not isinstance(name, str) or not isinstance(field, str):
            raise TypeError('name and field must be text')
        if not isinstance(detail, str) or not detail:
            raise TypeError('detail must be non-empty text')
        super().__init__(code, name, detail, field)
        self.code, self.name, self.detail, self.field = code, name, detail, field

    def __str__(self):
        where = f'{self.name}#{self.field}' if self.field else self.name
        return f'{where}: {self.code}: {self.detail}'


def _text_problem(value, limit):
    """Why ``value`` is no valid reason or author text (CL-08 §7.1), or ``None``."""
    if not isinstance(value, str):
        return 'is not text'
    if not 1 <= len(value) <= limit:
        return f'must have 1 to {limit} characters, has {len(value)}'
    if not value.strip():
        return 'is blank'
    if _CONTROL.search(value):
        return 'has a control character'
    return None


@dataclass(frozen=True)
class QuarantineEntry:
    """One quarantined image digest and why (CL-08 §7)."""

    digest: str                  # sha256:<64 lowercase hex>
    reason: str
    author: str
    date: date                   # datetime.date; never compared with a clock

    def __post_init__(self):
        if not isinstance(self.digest, str) or DIGEST.fullmatch(self.digest) is None:
            raise ValueError(f'quarantine digest must be sha256:<64 lowercase hex>, got {self.digest!r}')
        for name, limit in (('reason', REASON_LIMIT), ('author', AUTHOR_LIMIT)):
            problem = _text_problem(getattr(self, name), limit)
            if problem is not None:
                raise ValueError(f'quarantine {name} {problem}')
        if type(self.date) is not date:
            raise ValueError(f'quarantine date must be a datetime.date, got {self.date!r}')


class _Reader:
    """The checks of one file; every refusal names the file."""

    def __init__(self, name):
        if not isinstance(name, str):
            raise TypeError(f'the policy file name must be text, got {name!r}')
        self.name = name

    def fail(self, code, detail, field=''):
        return PolicyConfigurationError(code, self.name, detail, field)

    # --- steps 1 to 5 ------------------------------------------------------------------------
    def document(self, content):
        if not isinstance(content, bytes):
            raise TypeError(f'policy content must be bytes, got {type(content).__name__}')
        if content.startswith(_BOM):
            raise self.fail(PolicyErrorCode.INVALID_ENCODING, 'the file starts with a UTF-8 byte order mark')
        try:
            text = content.decode('utf-8')
        except UnicodeDecodeError as error:
            raise self.fail(PolicyErrorCode.INVALID_ENCODING,
                            f'not strict UTF-8 at byte {error.start}') from error
        self.nesting(text)
        try:
            value = json.loads(text, object_pairs_hook=self.object_pairs, parse_constant=self.constant,
                               parse_float=self.fraction, parse_int=self.integer)
        except RecursionError as error:
            raise self.fail(PolicyErrorCode.INVALID_JSON, 'the document nests too deeply') from error
        except ValueError as error:
            detail = (f'{error.msg} at line {error.lineno}, column {error.colno}'
                      if isinstance(error, json.JSONDecodeError) else str(error) or type(error).__name__)
            raise self.fail(PolicyErrorCode.INVALID_JSON, detail) from error
        self.scalar_values(value)
        if not isinstance(value, dict):
            raise self.fail(PolicyErrorCode.WRONG_TYPE, f'the document must be a JSON object, not {_kind(value)}')
        return value

    def nesting(self, text):
        depth = deepest = 0
        in_string = escaped = False
        for character in text:
            if in_string:
                if escaped:
                    escaped = False
                elif character == '\\':
                    escaped = True
                elif character == '"':
                    in_string = False
            elif character == '"':
                in_string = True
            elif character in '[{':
                depth += 1
                deepest = max(deepest, depth)
            elif character in ']}':
                depth = max(depth - 1, 0)
        if deepest > MAX_NESTING:
            raise self.fail(PolicyErrorCode.INVALID_JSON,
                            f'{deepest} levels of objects and lists, more than {MAX_NESTING}')

    def object_pairs(self, pairs):
        seen = set()
        for key, _ in pairs:
            if key in seen:
                raise self.fail(PolicyErrorCode.DUPLICATE_PROPERTY, f'property {key!r} appears more than once')
            seen.add(key)
        return dict(pairs)

    def constant(self, literal):
        raise self.fail(PolicyErrorCode.INVALID_NUMBER, f'{literal} is not a JSON integer')

    def fraction(self, literal):
        raise self.fail(PolicyErrorCode.INVALID_NUMBER, f'{literal!r} has a fraction or an exponent')

    def integer(self, literal):
        digits = len(literal.removeprefix('-'))
        if digits > MAX_INTEGER_DIGITS:
            raise self.fail(PolicyErrorCode.INVALID_NUMBER,
                            f'an integer of {digits} digits, more than {MAX_INTEGER_DIGITS}')
        return int(literal)

    def scalar_values(self, value):
        texts = [value] if isinstance(value, str) else []
        if isinstance(value, dict):
            texts += list(value)
            for item in value.values():
                self.scalar_values(item)
        elif isinstance(value, list):
            for item in value:
                self.scalar_values(item)
        for text in texts:
            if _SURROGATE.search(text):
                raise self.fail(PolicyErrorCode.INVALID_ENCODING, 'a string holds a surrogate code point')

    # --- steps 6 to 8 ------------------------------------------------------------------------
    def discriminator(self, document, policy):
        found = self.required(document, '', 'policy', str)
        if found != policy:
            raise self.fail(PolicyErrorCode.WRONG_SCHEMA,
                            f'policy {found!r} is not {policy!r}', '/policy')
        version = self.required(document, '', 'schema_version', int)
        if version != SCHEMA_VERSION:
            raise self.fail(PolicyErrorCode.WRONG_SCHEMA,
                            f'schema_version {version!r} is not {SCHEMA_VERSION}', '/schema_version')

    def required(self, mapping, pointer, name, kind):
        if name not in mapping:
            raise self.fail(PolicyErrorCode.MISSING_FIELD, f'{name!r} is missing', f'{pointer}/{name}')
        return self.typed(mapping[name], kind, f'{pointer}/{name}')

    def typed(self, value, kind, pointer):
        if kind is int:
            valid = type(value) is int
        elif kind is bool:
            valid = type(value) is bool
        else:
            valid = isinstance(value, kind)
        if not valid:
            raise self.fail(PolicyErrorCode.WRONG_TYPE, f'expected {_label(kind)}, found {_kind(value)}', pointer)
        return value

    def fields(self, mapping, pointer, names):
        """Step 7: unknown fields, then missing fields in schema order."""
        unknown = sorted(set(mapping) - set(names))
        if unknown:
            raise self.fail(PolicyErrorCode.UNKNOWN_FIELD,
                            'unknown fields ' + ', '.join(repr(name) for name in unknown), pointer)
        for name in names:
            if name not in mapping:
                raise self.fail(PolicyErrorCode.MISSING_FIELD, f'{name!r} is missing', f'{pointer}/{name}')

    def element(self, value, pointer, names):
        self.typed(value, dict, pointer)
        self.fields(value, pointer, names)
        return value


_LABELS = ((str, 'text'), (int, 'an integer'), (bool, 'a boolean'), (list, 'a list'), (dict, 'an object'))


def _label(kind):
    return next(label for candidate, label in _LABELS if candidate is kind)


def _kind(value):
    if value is None:
        return 'null'
    if isinstance(value, bool):
        return 'a boolean'
    if isinstance(value, int):
        return 'an integer'
    if isinstance(value, str):
        return 'text'
    if isinstance(value, list):
        return 'a list'
    if isinstance(value, dict):
        return 'an object'
    return type(value).__name__


_PROMOTION_FIELDS = ('policy', 'schema_version', 'environment', 'enabled', 'units', 'soak_hours')
_UNIT_FIELDS = ('unit', 'members')
_PRODUCERS_FIELDS = ('policy', 'schema_version', 'producers')
_PRODUCER_FIELDS = ('repository', 'repository_id', 'owner_id')
_QUARANTINE_FIELDS = ('policy', 'schema_version', 'entries')
_ENTRY_FIELDS = ('digest', 'reason', 'author', 'date')


def decode_promotion(name: str, environment: Environment, content: bytes) -> PromotionPolicy:
    """The promotion policy of ``environment``, the environment its file name declares (CL-08 §5)."""
    if not isinstance(environment, Environment):
        raise TypeError(f'environment must be an Environment, got {environment!r}')
    reader = _Reader(name)
    document = reader.document(content)
    reader.discriminator(document, 'promotion')
    reader.fields(document, '', _PROMOTION_FIELDS)
    declared = reader.typed(document['environment'], str, '/environment')
    if declared != environment.value:
        raise reader.fail(PolicyErrorCode.ENVIRONMENT_MISMATCH,
                          f'environment {declared!r} is not the {environment.value} of the file name',
                          '/environment')
    enabled = reader.typed(document['enabled'], bool, '/enabled')
    units = _promotion_units(reader, reader.typed(document['units'], list, '/units'))
    if not units and enabled:
        raise reader.fail(PolicyErrorCode.EMPTY_SCOPE, 'an enabled policy needs at least one unit', '/units')
    hours = reader.typed(document['soak_hours'], int, '/soak_hours')
    ceiling = MAXIMUM_SOAK // _HOUR
    soak = timedelta(hours=hours) if 0 <= hours <= ceiling else None
    if soak is None or not environment.minimum_soak <= soak <= MAXIMUM_SOAK:
        raise reader.fail(PolicyErrorCode.SOAK_OUT_OF_RANGE,
                          f'soak_hours {hours} is outside {environment.minimum_soak // _HOUR} to {ceiling} '
                          f'for {environment.value}', '/soak_hours')
    return PromotionPolicy(environment, enabled, units, soak)


def _promotion_units(reader, items):
    units = []
    for index, item in enumerate(items):
        pointer = f'/units/{index}'
        reader.element(item, pointer, _UNIT_FIELDS)
        value = reader.typed(item['unit'], str, f'{pointer}/unit')
        try:
            unit = UnitId(value)
        except IdentityError as error:
            raise reader.fail(PolicyErrorCode.UNKNOWN_UNIT, f'{value!r} is not a canonical release unit',
                              f'{pointer}/unit') from error
        members = reader.typed(item['members'], list, f'{pointer}/members')
        for position, member in enumerate(members):
            reader.typed(member, str, f'{pointer}/members/{position}')
        if tuple(members) != unit.unit.members:
            raise reader.fail(PolicyErrorCode.UNIT_MEMBERS,
                              f'{unit} has the members {list(unit.unit.members)!r}, in this order, '
                              f'not {members!r}', f'{pointer}/members')
        if unit in units:
            raise reader.fail(PolicyErrorCode.DUPLICATE_UNIT, f'{unit} appears more than once', f'{pointer}/unit')
        if units and unit.position < units[-1].position:
            raise reader.fail(PolicyErrorCode.UNIT_ORDER, f'{unit} is out of canonical order', f'{pointer}/unit')
        units.append(unit)
    return tuple(units)


def decode_producers(name: str, content: bytes) -> tuple[ProducerIdentity, ...]:
    """The accepted producers, in file order (CL-08 §6)."""
    reader = _Reader(name)
    document = reader.document(content)
    reader.discriminator(document, 'producers')
    reader.fields(document, '', _PRODUCERS_FIELDS)
    items = reader.typed(document['producers'], list, '/producers')
    if not items:
        raise reader.fail(PolicyErrorCode.EMPTY_PRODUCERS, 'at least one producer is required', '/producers')
    producers, ids, repositories = [], set(), set()
    for index, item in enumerate(items):
        pointer = f'/producers/{index}'
        reader.element(item, pointer, _PRODUCER_FIELDS)
        repository = reader.typed(item['repository'], str, f'{pointer}/repository')
        for field in ('repository_id', 'owner_id'):
            value = reader.typed(item[field], int, f'{pointer}/{field}')
            if not 1 <= value <= MAX_PRODUCER_ID:
                raise reader.fail(PolicyErrorCode.INVALID_PRODUCER,
                                  f'{field} {value} is outside 1 to {MAX_PRODUCER_ID}', f'{pointer}/{field}')
        try:
            producer = ProducerIdentity(repository, item['repository_id'], item['owner_id'])
        except IdentityError as error:
            raise reader.fail(PolicyErrorCode.INVALID_PRODUCER, f'repository {repository!r} is not owner/name',
                              f'{pointer}/repository') from error
        folded = producer.repository.casefold()
        if producer.repository_id in ids or folded in repositories:
            raise reader.fail(PolicyErrorCode.DUPLICATE_PRODUCER,
                              f'{producer.repository!r} ({producer.repository_id}) repeats a producer', pointer)
        ids.add(producer.repository_id)
        repositories.add(folded)
        producers.append(producer)
    return tuple(producers)


def decode_quarantine(name: str, content: bytes) -> tuple[QuarantineEntry, ...]:
    """The quarantined index digests and why, in file order (CL-08 §7). An empty list is valid."""
    reader = _Reader(name)
    document = reader.document(content)
    reader.discriminator(document, 'quarantine')
    reader.fields(document, '', _QUARANTINE_FIELDS)
    items = reader.typed(document['entries'], list, '/entries')
    entries, digests = [], set()
    for index, item in enumerate(items):
        pointer = f'/entries/{index}'
        reader.element(item, pointer, _ENTRY_FIELDS)
        digest = reader.typed(item['digest'], str, f'{pointer}/digest')
        if DIGEST.fullmatch(digest) is None:
            raise reader.fail(PolicyErrorCode.INVALID_DIGEST, f'{digest!r} is not sha256:<64 lowercase hex>',
                              f'{pointer}/digest')
        if digest in digests:
            raise reader.fail(PolicyErrorCode.DUPLICATE_DIGEST, f'{digest} appears more than once',
                              f'{pointer}/digest')
        texts = {}
        for field, limit in (('reason', REASON_LIMIT), ('author', AUTHOR_LIMIT)):
            value = reader.typed(item[field], str, f'{pointer}/{field}')
            problem = _text_problem(value, limit)
            if problem is not None:
                raise reader.fail(PolicyErrorCode.INVALID_TEXT, f'{field} {problem}', f'{pointer}/{field}')
            texts[field] = value
        written = reader.typed(item['date'], str, f'{pointer}/date')
        if _DATE.fullmatch(written) is None:
            raise reader.fail(PolicyErrorCode.INVALID_DATE, f'{written!r} is not YYYY-MM-DD', f'{pointer}/date')
        try:
            day = date.fromisoformat(written)
        except ValueError as error:
            raise reader.fail(PolicyErrorCode.INVALID_DATE, f'{written!r} is not a calendar date',
                              f'{pointer}/date') from error
        digests.add(digest)
        entries.append(QuarantineEntry(digest, texts['reason'], texts['author'], day))
    return tuple(entries)
