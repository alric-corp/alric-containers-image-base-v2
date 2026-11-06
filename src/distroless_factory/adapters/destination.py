"""Global destination gates of DEV (CL-09 §6): the records bucket checks and their aggregation.

Pure: the transport makes one request per call (``drivers/s3_configuration.py``) and this
module only interprets what it returned or raised, by the matrix of CL-09 §6.4. Only a
confirmed fact different from the expected one is ``FAILED``; 401, 403, 5xx, a lost or
uninterpretable answer and a status or code without a row of its own are
``NOT_CONCLUDED``. Any exception other than ``StorageError`` and ``ResponseLost``
propagates: it is a defect, never a gate outcome.

Limits (CL-09 §6.5): the policy check is a drift alarm by ``Sid`` and ``Effect``; it does
not compare actions, resources or conditions, which the CL-10 read-back does. The
checks see the bucket as it is when they run, never a change made after them.
"""
from dataclasses import dataclass
from enum import StrEnum
import json
from typing import Protocol

from distroless_factory.adapters.s3_receipts import ResponseLost, StorageError

VERSIONING_CHECK = 'records-bucket-versioning'
POLICY_CHECK = 'records-bucket-policy'
VERSIONING_PERMISSION = 's3:GetBucketVersioning'
POLICY_PERMISSION = 's3:GetBucketPolicy'


class CheckResult(StrEnum):
    PASSED = 'PASSED'
    FAILED = 'FAILED'
    NOT_CONCLUDED = 'NOT_CONCLUDED'


@dataclass(frozen=True)
class DestinationCheck:
    """The single record of one destination check (CL-09 §6.1, decision B)."""

    check: str           # 'records-bucket-versioning', 'records-bucket-policy', 'registry-repositories', ...
    result: CheckResult
    permission: str      # the read permission the check needs, for the report
    detail: str          # non-empty; what was seen, or why it did not conclude

    def __post_init__(self):
        if not isinstance(self.check, str) or not self.check:
            raise ValueError(f'check must be non-empty text, got {self.check!r}')
        if not isinstance(self.result, CheckResult):
            raise ValueError(f'result must be a CheckResult, got {self.result!r}')
        if not isinstance(self.permission, str) or not self.permission:
            raise ValueError(f'permission must be non-empty text, got {self.permission!r}')
        if not isinstance(self.detail, str) or not self.detail.strip():
            raise ValueError('detail must be non-blank text')


class BucketConfigurationTransport(Protocol):
    """One request per call, never retried."""

    def versioning_status(self) -> object:
        """GetBucketVersioning: the Status member as returned, None when absent."""
        ...

    def policy_document(self) -> object:
        """GetBucketPolicy: the Policy member as returned."""
        ...


def _storage_result(error: StorageError, check: str) -> tuple[CheckResult, str]:
    """The §6.4 row of a store answer; anything without its own row does not conclude."""
    status, code = error.status, error.code
    seen = f'{check}: the store answered {status} {code}'
    if type(status) is not int:
        return CheckResult.NOT_CONCLUDED, f'{seen}, a status without a row (G2 §8.1, item 6)'
    if status in (401, 403):
        return CheckResult.NOT_CONCLUDED, (f'{seen}: this identity did not read the configuration '
                                           '(permission, credential or bucket owner; 403 does not tell which)')
    if status == 404:
        return CheckResult.FAILED, f'{seen}: the bucket or its configuration does not exist'
    if status == 301:
        return CheckResult.FAILED, f'{seen}: the bucket answered from another region'
    if status == 405:
        if check == POLICY_CHECK:
            return CheckResult.FAILED, f'{seen}: the identity is outside the owning account (V-10)'
        return CheckResult.NOT_CONCLUDED, f'{seen}, not documented for the operation'
    if 500 <= status <= 599:
        return CheckResult.NOT_CONCLUDED, f'{seen}: the store did not conclude'
    return CheckResult.NOT_CONCLUDED, f'{seen}, a status or code without a row (G2 §8.1, item 6)'


def _read(read, check):
    """(value, None) for a returned value, or (None, (result, detail)) for a translated error."""
    try:
        return read(), None
    except StorageError as error:
        return None, _storage_result(error, check)
    except ResponseLost as error:
        return None, (CheckResult.NOT_CONCLUDED, f'{check}: the answer was lost ({error})')


def _versioning(transport) -> DestinationCheck:
    value, refused = _read(transport.versioning_status, VERSIONING_CHECK)
    if refused is not None:
        result, detail = refused
    elif type(value) is str and value == 'Enabled':
        result, detail = CheckResult.PASSED, 'Status is Enabled'
    elif value is None:
        result, detail = CheckResult.FAILED, 'Status is absent: versioning was never enabled'
    elif type(value) is str and value == 'Suspended':
        result, detail = CheckResult.FAILED, 'Status is Suspended'
    else:
        result, detail = CheckResult.NOT_CONCLUDED, f'Status {value!r} is not a documented value'
    return DestinationCheck(VERSIONING_CHECK, result, VERSIONING_PERMISSION, detail)


class _Unreadable(Exception):
    """The policy document is not an object whose statements can be judged."""


def _unique_object(pairs):
    found = {}
    for key, value in pairs:
        if key in found:
            raise _Unreadable(f'the member {key!r} appears twice')
        found[key] = value
    return found


def _no_constant(name):
    raise _Unreadable(f'{name} is not JSON')


def _statements(value) -> list:
    """The statements of a policy document, or ``_Unreadable``."""
    if type(value) is not str:
        raise _Unreadable(f'the Policy member is {type(value).__name__}, not text')
    try:
        document = json.loads(value, object_pairs_hook=_unique_object, parse_constant=_no_constant)
    except ValueError as error:
        raise _Unreadable(f'the Policy member is not JSON: {error}') from None
    if type(document) is not dict:
        raise _Unreadable('the policy is not a JSON object')
    statements = document.get('Statement')
    if type(statements) is dict:
        statements = [statements]
    if type(statements) is not list or not all(type(item) is dict for item in statements):
        raise _Unreadable('Statement is absent or neither an object nor a list of objects')
    for item in statements:
        if 'Sid' in item and type(item['Sid']) is not str:
            raise _Unreadable(f'a Sid is {type(item["Sid"]).__name__}, not text')
        if type(item.get('Effect')) is not str:
            raise _Unreadable('a statement has an Effect that is not text')
    return statements


def _policy(transport, deny_sids) -> DestinationCheck:
    value, refused = _read(transport.policy_document, POLICY_CHECK)
    if refused is not None:
        result, detail = refused
        return DestinationCheck(POLICY_CHECK, result, POLICY_PERMISSION, detail)
    try:
        statements = _statements(value)
    except _Unreadable as error:
        return DestinationCheck(POLICY_CHECK, CheckResult.NOT_CONCLUDED, POLICY_PERMISSION, str(error))
    problems = []
    for sid in deny_sids:
        found = [item for item in statements if item.get('Sid') == sid]
        if not found:
            problems.append(f'{sid} is absent')
        elif len(found) > 1:
            problems.append(f'{sid} appears in {len(found)} statements')
        elif found[0]['Effect'] != 'Deny':
            problems.append(f'{sid} has Effect {found[0]["Effect"]!r}')
    if problems:
        return DestinationCheck(POLICY_CHECK, CheckResult.FAILED, POLICY_PERMISSION, '; '.join(problems))
    return DestinationCheck(POLICY_CHECK, CheckResult.PASSED, POLICY_PERMISSION,
                            f'each of the {len(deny_sids)} expected Sids is in exactly one Deny statement')


def check_records_bucket(transport: BucketConfigurationTransport,
                         deny_sids: tuple[str, ...]) -> tuple[DestinationCheck, DestinationCheck]:
    """The two records bucket checks, in this order; both always run (they are reads)."""
    if not isinstance(deny_sids, tuple) or not deny_sids or not all(type(sid) is str and sid for sid in deny_sids):
        raise ValueError('deny_sids must be a non-empty tuple of Sids')
    return _versioning(transport), _policy(transport, deny_sids)


def gates_passed(checks: tuple[DestinationCheck, ...]) -> bool | None:
    """None without any check (never an empty approval); False with any FAILED; else None
    with any NOT_CONCLUDED; else True (CL-09 §6.2)."""
    if not isinstance(checks, tuple) or not all(isinstance(item, DestinationCheck) for item in checks):
        raise TypeError('checks must be a tuple of DestinationCheck')
    results = {item.result for item in checks}
    if not checks:
        return None
    if CheckResult.FAILED in results:
        return False
    if CheckResult.NOT_CONCLUDED in results:
        return None
    return True
