"""Canonical forms: the hash of an IAM document, the CL-10 §4.1 policy comparison and JSON bytes.

Three different things, kept apart on purpose:

* ``document_sha256`` is the versioned hash representation of an IAM document (a trust or an
  inline policy). Version ``cl10-4.10-v2`` follows steps 1 to 6 of §4.10 of the CL-10 amendment
  delivered in 07611e5 (input, not contract until accepted). The evidence keeps this hash, never
  the document.
* ``policy_comparison_form`` is the CL-10 §4.1 comparison of a policy read from AWS with a
  repository fixture. The policy is JSON (S3 ``GetBucketPolicy``) and is parsed, never URL-decoded:
  only an IAM document that arrives as encoded text goes through ``decode_document``. Scalars
  count as one-item lists, the order of actions, resources, principal identifiers and condition
  values does not matter, statements are matched by ``Sid``, and nothing else is normalised away.
* ``canonical_json`` is the byte form used to hash a sanitized response.

Choices of version ``cl10-4.10-v2`` where the text of §4.10 leaves room. Each one is pinned by a
test in ``tests/test_canonical.py``; a reading different from these gives another hash for the
same document, so a new reading is a new version, never a silent change:

* C1, step 1: only ``Action``, ``Resource`` and ``Principal`` become one-item lists, the principal
  given as text and the value of each principal kind; ``NotAction``, ``NotResource``,
  ``NotPrincipal`` and the condition values stay as they are.
* C2, step 2: every list, at any depth, is sorted and loses its duplicates; text by its UTF-8
  bytes, any other value by the bytes of its canonical JSON, all in one order. Duplicates are
  retired by typed identity (the canonical JSON of the value, so ``"1"``, ``1``, ``1.0`` and
  ``true`` are four values), and a tie in the order is broken by that identity.
* C3, step 3: the statements lose their duplicates like a list and are ordered by the UTF-8 bytes
  of their ``Sid`` (an absent ``Sid`` counts as empty), ties by their canonical bytes.
* C4, step 4: keys in code point order, the same as the order of their UTF-8 bytes.
* C5, step 5: the escapes JSON itself requires stay (``\\"``, ``\\\\`` and the control characters,
  all ASCII); text outside ASCII is written as UTF-8, never as ``\\u`` escapes; numbers as Python's
  ``json`` writes them; a text that UTF-8 cannot encode (a lone surrogate) makes the document
  unreadable.
* C6: every key of the document besides ``Statement`` (``Version``, ``Id``) is kept.

Version history. ``cl10-4.10-v1`` (9d89632) retired duplicates by the sort key, so a text and a
non-text value with the same key (``"1"`` and ``1``, ``"true"`` and ``true``) collapsed to the first
one met and the hash depended on the order of the list. ``cl10-4.10-v2`` fixes that and nothing else:
a document without such a pair has the same bytes and the same hash in both versions (the two B1
documents among them); a document with such a pair had no stable v1 hash.

The two operator documents of 5e50bca reproduce the B1 hashes with these choices. That check
tells apart C1 for the principal value and for the condition values, C4, the compact form of C5,
C6, the list order of C2 and the statement order of C3. It does not tell apart the rest: those two
documents have no duplicate, no statement without ``Sid``, no ``Not*`` element, no number and no
text outside ASCII.
"""

import hashlib
import json
import re
import urllib.parse

HASH_REPRESENTATION = 'cl10-4.10-v2'

# §4.10 step 1 names exactly these three elements. NotAction, NotResource and NotPrincipal are
# left as they are: the text does not list them, and version 1 does not add to it.
_SCALAR_TO_LIST = ('Action', 'Resource')
_PRINCIPAL_KEYS = ('Principal',)


class DocumentError(ValueError):
    """A document is not readable as an IAM policy: not JSON, a repeated key, or a wrong shape.

    Its message names an element of the grammar or the position of a statement, never a key, a
    value or a ``Sid`` of the document: the message reaches the evidence.
    """


def canonical_json(value):
    """Compact JSON, sorted keys, UTF-8 without escaping non-ASCII text (§4.10 step 5)."""
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def _no_repeated_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise DocumentError('an object repeats a key')
        result[key] = value
    return result


def parse_json_document(value):
    """A JSON document given as an object or as JSON text, parsed and never decoded (F1).

    The ``Policy`` of S3 ``GetBucketPolicy``, the ECR policy texts and the lifecycle text are JSON
    already: a string inside them keeps its literal content, so ``%2A`` stays ``%2A``. Repeated keys
    are refused. This is a parse, not a guess: it does not look at the text to decide whether to decode it.
    """
    if isinstance(value, dict):
        return value
    if not isinstance(value, str):
        raise DocumentError('document is neither an object nor text')
    try:
        document = json.loads(value, object_pairs_hook=_no_repeated_keys)
    except DocumentError:
        raise
    except ValueError as error:
        raise DocumentError(f'not JSON: {error.__class__.__name__}') from None
    if not isinstance(document, dict):
        raise DocumentError('document is not a JSON object')
    return document


def decode_document(value):
    """An IAM document as the IAM API gives it: an already decoded object, or URL-encoded JSON text.

    botocore decodes IAM policy documents after the call (``json_decode_policies``); a text that
    still arrives is URL-decoded (RFC 3986, as the IAM operations document) and then parsed. Only
    for IAM documents: a document that is JSON already goes through ``parse_json_document``.
    """
    if isinstance(value, str):
        value = urllib.parse.unquote(value)
    return parse_json_document(value)


def _statements(document):
    statements = document.get('Statement')
    if isinstance(statements, dict):
        return [statements]
    if isinstance(statements, list) and all(isinstance(item, dict) for item in statements):
        return list(statements)
    raise DocumentError('Statement is neither an object nor a list of objects')


_SCALARS = (str, bool, int, float)


def _texts(value):
    return isinstance(value, str) or (isinstance(value, list) and all(isinstance(item, str) for item in value))


def _scalars(value):
    return isinstance(value, _SCALARS) or (isinstance(value, list)
                                           and all(isinstance(item, _SCALARS) for item in value))


def shape_problem(document):
    """``None`` when every statement has the shape of the IAM policy grammar; else what differs.

    The grammar the checks read: ``Statement`` an object or a list of objects; ``Sid`` and ``Effect``
    text; ``Action``, ``NotAction``, ``Resource`` and ``NotResource`` text or a list of text;
    ``Principal`` and ``NotPrincipal`` text (``*``) or an object of principal kinds to text or lists
    of text; ``Condition`` an object of operators to objects of keys to a scalar or a list of
    scalars. A document of another shape is unreadable (amendment §4.10: inconclusive), never a
    crash. The answer names the element and the position of the statement, never a value.
    """
    try:
        statements = _statements(document)
    except DocumentError as error:
        return str(error)
    for position, statement in enumerate(statements, 1):
        for key in ('Sid', 'Effect'):
            if key in statement and not isinstance(statement[key], str):
                return f'statement {position}: {key} is not text'
        for key in ('Action', 'NotAction', 'Resource', 'NotResource'):
            if key in statement and not _texts(statement[key]):
                return f'statement {position}: {key} is neither text nor a list of text'
        for key in ('Principal', 'NotPrincipal'):
            principal = statement.get(key)
            if key in statement and not (isinstance(principal, str) or (isinstance(principal, dict) and all(
                    isinstance(kind, str) and _texts(ids) for kind, ids in principal.items()))):
                return f'statement {position}: {key} has an unexpected shape'
        condition = statement.get('Condition')
        if 'Condition' in statement and not (isinstance(condition, dict) and all(
                isinstance(body, dict) and all(_scalars(values) for values in body.values())
                for body in condition.values())):
            return f'statement {position}: Condition has an unexpected shape'
    return None


def _sort_key(item):
    if isinstance(item, str):
        return item.encode('utf-8')
    return canonical_json(item)


def _identity(item):
    """The typed identity of a value: its canonical JSON, where ``"1"``, ``1``, ``1.0`` and ``true`` differ.

    The sort key above is the C2 order and is not an identity: the text ``1`` and the number ``1``
    share it. Duplicates are retired by identity, and a tie in the order is broken by identity, so
    every permutation of a list gives the same bytes.
    """
    return canonical_json(item)


def _ordered(items):
    return sorted(items, key=lambda item: (_sort_key(item), _identity(item)))


def _sorted_unique(items):
    unique = {}
    for item in items:
        unique.setdefault(_identity(item), item)
    return _ordered(unique.values())


def _normalise(value):
    """Step 2 and 4: every list sorted by its UTF-8 bytes and without duplicates; objects recursed."""
    if isinstance(value, dict):
        return {key: _normalise(item) for key, item in value.items()}
    if isinstance(value, list):
        return _sorted_unique([_normalise(item) for item in value])
    return value


def _step_one(statement):
    result = dict(statement)
    for key in _SCALAR_TO_LIST:
        if isinstance(result.get(key), str):
            result[key] = [result[key]]
    for key in _PRINCIPAL_KEYS:
        principal = result.get(key)
        if isinstance(principal, str):
            result[key] = [principal]
        elif isinstance(principal, dict):
            result[key] = {kind: [ids] if isinstance(ids, str) else ids for kind, ids in principal.items()}
    return result


def document_bytes(document):
    """The exact byte sequence that ``document_sha256`` hashes (§4.10 steps 1 to 5)."""
    document = decode_document(document)
    statements = _statements(document)
    try:
        statements = [_normalise(_step_one(statement)) for statement in statements]
        unique = {}
        for statement in statements:
            unique.setdefault(canonical_json(statement), statement)
        ordered = sorted(unique.values(), key=lambda s: (str(s.get('Sid', '')).encode('utf-8'), canonical_json(s)))
        rest = {key: _normalise(value) for key, value in document.items() if key != 'Statement'}
        rest['Statement'] = ordered
        return canonical_json(rest)
    except UnicodeEncodeError:  # C5: a lone surrogate has no UTF-8 form
        raise DocumentError('a text that UTF-8 cannot encode') from None


def document_sha256(document):
    """Step 6: SHA-256 of the canonical bytes, 64 lower-case hexadecimal characters."""
    return sha256_hex(document_bytes(document))


def _as_sorted_list(value):
    items = [value] if not isinstance(value, list) else value
    return _ordered(items)


def policy_comparison_form(document):
    """CL-10 §4.1: the form in which a policy read from AWS is compared with its fixture.

    Raises ``DocumentError`` when a statement has no ``Sid`` or a ``Sid`` repeats, because the
    statements are matched by ``Sid``, and when a statement does not have the shape of the grammar
    (``shape_problem``). Nothing is discarded: any extra field, operator, condition or statement
    makes two forms differ.
    """
    document = parse_json_document(document)
    problem = shape_problem(document)
    if problem is not None:
        raise DocumentError(problem)
    by_sid = {}
    for statement in _statements(document):
        sid = statement.get('Sid')
        if not isinstance(sid, str) or not sid:
            raise DocumentError('a statement has no Sid')
        if sid in by_sid:
            raise DocumentError('a Sid repeats')
        form = {}
        for key, value in statement.items():
            if key in ('Action', 'NotAction', 'Resource', 'NotResource'):
                form[key] = _as_sorted_list(value)
            elif key in ('Principal', 'NotPrincipal'):
                form[key] = (_as_sorted_list(value) if isinstance(value, str)
                             else {kind: _as_sorted_list(ids) for kind, ids in value.items()})
            elif key == 'Condition' and isinstance(value, dict):
                form[key] = {operator: {name: _as_sorted_list(item) for name, item in body.items()}
                             if isinstance(body, dict) else body for operator, body in value.items()}
            else:
                form[key] = value
        by_sid[sid] = form
    rest = {key: value for key, value in document.items() if key != 'Statement'}
    rest['Statement'] = by_sid
    return rest


def wildcard_match(pattern, value, *, ignore_case=False):
    """IAM wildcard semantics: ``*`` is any sequence (``/`` included) and ``?`` one character."""
    if ignore_case:
        pattern, value = pattern.lower(), value.lower()
    expression = ''.join('.*' if char == '*' else '.' if char == '?' else re.escape(char) for char in pattern)
    return re.fullmatch(expression, value, flags=re.DOTALL) is not None
