"""Canonical forms: the hash of an IAM document, the CL-10 §4.1 policy comparison and JSON bytes.

Three different things, kept apart on purpose:

* ``document_sha256`` is the versioned hash representation of an IAM document (a trust or an
  inline policy). Version ``cl10-4.10-v1`` follows steps 1 to 6 of §4.10 of the CL-10 amendment
  delivered in 07611e5 (input, not contract until accepted). The evidence keeps this hash, never
  the document.
* ``policy_comparison_form`` is the CL-10 §4.1 comparison of a policy read from AWS with a
  repository fixture: scalars count as one-item lists, the order of actions, resources, principal
  identifiers and condition values does not matter, statements are matched by ``Sid``, and nothing
  else is normalised away.
* ``canonical_json`` is the byte form used to hash a sanitized response.
"""

import hashlib
import json
import re
import urllib.parse

HASH_REPRESENTATION = 'cl10-4.10-v1'

# §4.10 step 1 names exactly these three elements. NotAction, NotResource and NotPrincipal are
# left as they are: the text does not list them, and version 1 does not add to it.
_SCALAR_TO_LIST = ('Action', 'Resource')
_PRINCIPAL_KEYS = ('Principal',)


class DocumentError(ValueError):
    """A document is not readable as an IAM policy: not JSON, a repeated key, or a wrong shape."""


def canonical_json(value):
    """Compact JSON, sorted keys, UTF-8 without escaping non-ASCII text (§4.10 step 5)."""
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode('utf-8')


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def _no_repeated_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise DocumentError(f'repeated key {key!r}')
        result[key] = value
    return result


def decode_document(value):
    """A document as the IAM API gives it: an already decoded object, or URL-encoded JSON text.

    botocore decodes IAM policy documents after the call (``json_decode_policies``); a text that
    still arrives is URL-decoded and parsed here, refusing repeated keys.
    """
    if isinstance(value, dict):
        return value
    if not isinstance(value, str):
        raise DocumentError('document is neither an object nor text')
    text = urllib.parse.unquote(value)
    try:
        document = json.loads(text, object_pairs_hook=_no_repeated_keys)
    except DocumentError:
        raise
    except ValueError as error:
        raise DocumentError(f'not JSON: {error.__class__.__name__}') from None
    if not isinstance(document, dict):
        raise DocumentError('document is not a JSON object')
    return document


def _statements(document):
    statements = document.get('Statement')
    if isinstance(statements, dict):
        return [statements]
    if isinstance(statements, list) and all(isinstance(item, dict) for item in statements):
        return list(statements)
    raise DocumentError('Statement is neither an object nor a list of objects')


def _sort_key(item):
    if isinstance(item, str):
        return item.encode('utf-8')
    return canonical_json(item)


def _sorted_unique(items):
    unique = {}
    for item in items:
        unique.setdefault(_sort_key(item), item)
    return [unique[key] for key in sorted(unique)]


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
    statements = [_normalise(_step_one(statement)) for statement in _statements(document)]
    unique = {}
    for statement in statements:
        unique.setdefault(canonical_json(statement), statement)
    ordered = sorted(unique.values(), key=lambda s: (str(s.get('Sid', '')).encode('utf-8'), canonical_json(s)))
    rest = {key: _normalise(value) for key, value in document.items() if key != 'Statement'}
    rest['Statement'] = ordered
    return canonical_json(rest)


def document_sha256(document):
    """Step 6: SHA-256 of the canonical bytes, 64 lower-case hexadecimal characters."""
    return sha256_hex(document_bytes(document))


def _as_sorted_list(value):
    items = [value] if not isinstance(value, list) else value
    return sorted(items, key=_sort_key)


def policy_comparison_form(document):
    """CL-10 §4.1: the form in which a policy read from AWS is compared with its fixture.

    Raises ``DocumentError`` when a statement has no ``Sid`` or a ``Sid`` repeats, because the
    statements are matched by ``Sid``. Nothing is discarded: any extra field, operator, condition
    or statement makes two forms differ.
    """
    document = decode_document(document)
    by_sid = {}
    for statement in _statements(document):
        sid = statement.get('Sid')
        if not isinstance(sid, str) or not sid:
            raise DocumentError('a statement has no Sid')
        if sid in by_sid:
            raise DocumentError(f'Sid {sid!r} repeats')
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
