"""What may reach a file: masked values, no identifiers of the session, no document content.

``sanitize`` turns a response (already without ``ResponseMetadata``) into the form that is hashed
and written. It drops the keys that identify a session or a principal (request IDs, ``RoleId``,
``UserId``, credentials), replaces every IAM or resource policy document with its canonical
SHA-256, and masks account numbers: the DEV account becomes ``ACCOUNT_MARKER`` wherever it
appears, inside ARNs and bucket names too, and any other 12-digit number between non-alphanumeric
characters becomes ``OTHER_ACCOUNT_MARKER``. A 64-character digest is left as it is only where this
tool itself puts a hash it computed (see ``_HASH_MAPS``); a name or a key that comes from AWS and
looks like a digest is masked like any other text.
"""

import datetime
import re

from . import ACCOUNT, ACCOUNT_MARKER, OTHER_ACCOUNT_MARKER
from .canonical import DocumentError, canonical_json, document_sha256, parse_json_document, sha256_hex

# Keys never written, at any depth.
DROPPED_KEYS = frozenset({
    'ResponseMetadata', 'RequestId', 'HostId', 'RoleId', 'UserId', 'AccessKeyId', 'SecretAccessKey',
    'SessionToken', 'Credentials',
})
# IAM documents: replaced by the §4.10 hash (version cl10-4.10-v2).
IAM_DOCUMENT_KEYS = frozenset({'AssumeRolePolicyDocument', 'PolicyDocument'})
# Resource policy texts (S3 bucket policy, ECR lifecycle, repository and registry policies), when
# they arrive as text: replaced by the SHA-256 of their canonical JSON; the comparison with the
# fixture runs in memory. (IAM ``GetPolicy`` also has a ``Policy`` key, but it is a structure.)
RESOURCE_DOCUMENT_KEYS = frozenset({'Policy', 'lifecyclePolicyText', 'policyText'})

# Another account number stands between non-alphanumeric characters (ARN fields, bucket names,
# host labels).
_OTHER_ACCOUNT = re.compile(r'(?<![0-9A-Za-z])[0-9]{12}(?![0-9A-Za-z])')
_DIGEST = re.compile(r'[0-9a-f]{64}')


# The hashes this tool computes and declares are left as they are: a run of twelve decimal digits
# inside one is not an account. They sit under a key ``sha256`` or ``*_sha256`` (a text), or in a
# mapping of names to hashes under one of ``_HASH_MAPS`` (``observed.inline_sha256``,
# ``observed.roles`` of I-06 and R-05); the names in such a mapping are AWS data and stay masked.
_HASH_MAPS = frozenset({'inline_sha256', 'roles'})


def _declares_hash(key, item):
    if not isinstance(key, str):
        return False
    return key == 'sha256' or key.endswith('_sha256') or (key in _HASH_MAPS and isinstance(item, dict))


def mask_text(text):
    return _OTHER_ACCOUNT.sub(OTHER_ACCOUNT_MARKER, text.replace(ACCOUNT, ACCOUNT_MARKER))


def _document_summary(value):
    try:
        return {'sha256': document_sha256(value), 'representation': 'cl10-4.10-v2'}
    except DocumentError as error:
        return {'sha256': None, 'unreadable': str(error)}


def _resource_document_summary(value):
    if not isinstance(value, str):
        return {'sha256': None, 'unreadable': 'not text'}
    try:
        parsed = parse_json_document(value) if value.lstrip().startswith('{') else None
    except DocumentError as error:
        return {'sha256': None, 'unreadable': str(error)}
    if parsed is None:
        return {'sha256': None, 'unreadable': 'not a JSON object'}
    return {'sha256': sha256_hex(canonical_json(parsed)), 'representation': 'canonical-json'}


def sanitize(value, digests=False):
    """``digests`` is true under a key that declares a hash of this tool: a digest text stays as it is."""
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            if key in DROPPED_KEYS:
                continue
            if key in IAM_DOCUMENT_KEYS:
                result[key] = _document_summary(item)
            elif key in RESOURCE_DOCUMENT_KEYS and isinstance(item, str):
                result[key] = _resource_document_summary(item)
            else:
                result[mask_text(str(key))] = sanitize(item, digests or _declares_hash(key, item))
        return result
    if isinstance(value, (list, tuple)):
        return [sanitize(item, digests) for item in value]
    if isinstance(value, str):
        return value if digests and _DIGEST.fullmatch(value) else mask_text(value)
    if isinstance(value, datetime.datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=datetime.timezone.utc)
        return value.astimezone(datetime.timezone.utc).isoformat()
    if isinstance(value, (bytes, bytearray)):
        return {'sha256': sha256_hex(bytes(value))}
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return mask_text(str(value))


def sanitized_sha256(value):
    return sha256_hex(canonical_json(value))
