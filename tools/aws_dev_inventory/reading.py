"""One read: the call, its classification (CL-10 §9.1), the single repetition and the evidence.

CL-10 §9.1 states the rules for the CLI exit codes. With boto3 they become exceptions; the table
(sources in the IMPLEMENTATION_REPORT: AWS CLI "return codes" and the boto3 "error handling"
guide) is:

* CLI 254 (the service returned an error) = ``botocore.exceptions.ClientError``. With an
  access-denied code or HTTP 401/403, it is ``ACCESS_DENIED``, a finding, never an absence, and is
  not repeated; this is decided first, so a 401/403 that carries the "not found" code of the
  reading is still ``ACCESS_DENIED`` (§9.1: "401/403 nunca é ausência"). With an error code the
  reading lists as a result (``expected_codes``), it is that result: ``EXPECTED``. Any other code
  invalidates the read, which is repeated once.
* CLI 252 (invalid command) = ``ParamValidationError``: a defect of this tool, the phase stops.
* CLI 253 (configuration or credential) = the credential and configuration exceptions below, and
  the service codes that reject the credential itself (``CREDENTIAL_CODES``): the phase stops.
* CLI 255 (generic) = any other ``BotoCoreError`` (connection, timeout, pagination...): repeated
  once.

A read that fails twice is ``NOT_PROVEN``. Every attempt is kept, with its start and end in UTC.
"""

import dataclasses
import typing

import botocore
import botocore.exceptions

from .sanitize import sanitize, sanitized_sha256

ACCESS_DENIED_CODES = frozenset({'AccessDenied', 'AccessDeniedException', 'UnauthorizedOperation',
                                 'Forbidden', '403', '401'})
# Service error codes that say the credential itself is not usable: the phase stops (CLI 253 in
# spirit, even though the CLI reports them as 254).
CREDENTIAL_CODES = frozenset({'ExpiredToken', 'ExpiredTokenException', 'InvalidClientTokenId',
                              'UnrecognizedClientException', 'SignatureDoesNotMatch'})

CONFIGURATION_ERRORS = (
    botocore.exceptions.NoCredentialsError, botocore.exceptions.PartialCredentialsError,
    botocore.exceptions.CredentialRetrievalError, botocore.exceptions.ProfileNotFound,
    botocore.exceptions.NoRegionError, botocore.exceptions.TokenRetrievalError,
    botocore.exceptions.SSOError, botocore.exceptions.UnauthorizedSSOTokenError,
    botocore.exceptions.InvalidConfigError, botocore.exceptions.ConfigParseError,
    botocore.exceptions.ConfigNotFound, botocore.exceptions.RefreshWithMFAUnsupportedError,
    botocore.exceptions.InvalidRegionError,
)

OK = 'OK'
EXPECTED = 'EXPECTED'
ACCESS_DENIED = 'ACCESS_DENIED'
NOT_PROVEN = 'NOT_PROVEN'


class PhaseStopped(Exception):
    """The phase cannot go on: credentials/configuration (CLI 253) or an invalid command (CLI 252)."""

    def __init__(self, kind, reading_id, error_type):
        super().__init__(f'{kind} at {reading_id}: {error_type}')
        self.kind = kind
        self.reading_id = reading_id
        self.error_type = error_type


@dataclasses.dataclass(frozen=True)
class Reading:
    rid: str
    line: str
    client: str
    operation: str
    params: dict
    expected_codes: frozenset = frozenset()
    paginate: str = ''  # '' | 'paginator' | 'token'
    project: typing.Callable = None  # keeps only what the line uses (R-04: keys and versions)


@dataclasses.dataclass
class Attempt:
    number: int
    started_at: str
    finished_at: str
    outcome: str
    code: str = None
    http_status: int = None
    error_type: str = None


@dataclasses.dataclass
class Read:
    reading: Reading
    region: str
    started_at: str
    finished_at: str
    attempts: list
    outcome: str
    code: str = None
    pages: int = 0
    data: dict = None  # in memory only, for the evaluation; never written
    sanitized: object = None
    sha256: str = None

    def evidence(self):
        return {
            'started_at': self.started_at, 'finished_at': self.finished_at, 'outcome': self.outcome,
            'code': self.code, 'pages': self.pages, 'sha256': self.sha256,
            'attempts': [dataclasses.asdict(a) for a in self.attempts],
        }


def _without_metadata(response):
    return {key: value for key, value in response.items() if key != 'ResponseMetadata'}


class Executor:
    def __init__(self, clients, clock):
        self._clients = clients
        self._clock = clock

    def _paginated(self, client, reading):
        paginator = client.get_paginator(botocore.xform_name(reading.operation))
        iterator = paginator.paginate(**reading.params)
        merged, pages = {}, 0
        keys = [str(key.expression) for key in iterator.result_keys]
        for page in iterator:
            pages += 1
            for name, value in _without_metadata(page).items():
                if name in keys and isinstance(value, list):
                    merged.setdefault(name, []).extend(value)
                elif name in keys:
                    merged.setdefault(name, value)
        for name in keys:
            merged.setdefault(name, [])
        return merged, pages

    def _token(self, client, reading):
        method = getattr(client, botocore.xform_name(reading.operation))
        params, merged, pages = dict(reading.params), {}, 0
        while True:
            page = _without_metadata(method(**params))
            pages += 1
            token = page.pop('NextToken', None)
            for name, value in page.items():
                if isinstance(value, list):
                    merged.setdefault(name, []).extend(value)
                else:
                    merged[name] = value
            if not token:
                return merged, pages
            params['NextToken'] = token

    def _call(self, reading):
        client = self._clients.get(reading.client)
        if reading.paginate == 'paginator':
            return self._paginated(client, reading)
        if reading.paginate == 'token':
            return self._token(client, reading)
        return _without_metadata(getattr(client, botocore.xform_name(reading.operation))(**reading.params)), 1

    def read(self, reading):
        attempts = []
        started = self._clock()
        for number in (1, 2):
            attempt_start = self._clock()
            try:
                data, pages = self._call(reading)
            except botocore.exceptions.ClientError as error:
                code = str(error.response.get('Error', {}).get('Code', ''))
                status = error.response.get('ResponseMetadata', {}).get('HTTPStatusCode')
                if code in CREDENTIAL_CODES:
                    raise PhaseStopped('credentials-or-configuration', reading.rid, code) from None
                if code in ACCESS_DENIED_CODES or status in (401, 403):
                    outcome = ACCESS_DENIED
                elif code in reading.expected_codes:
                    outcome = EXPECTED
                else:
                    outcome = NOT_PROVEN
                attempts.append(Attempt(number, attempt_start, self._clock(), outcome, code, status,
                                        error.__class__.__name__))
                if outcome != NOT_PROVEN:
                    return self._done(reading, started, attempts, outcome, code, None, 0)
                continue
            except botocore.exceptions.ParamValidationError as error:
                attempts.append(Attempt(number, attempt_start, self._clock(), 'INVALID_COMMAND', None, None,
                                        error.__class__.__name__))
                raise PhaseStopped('invalid-command', reading.rid, error.__class__.__name__) from None
            except CONFIGURATION_ERRORS as error:
                raise PhaseStopped('credentials-or-configuration', reading.rid, error.__class__.__name__) from None
            except botocore.exceptions.BotoCoreError as error:
                attempts.append(Attempt(number, attempt_start, self._clock(), NOT_PROVEN, None, None,
                                        error.__class__.__name__))
                continue
            attempts.append(Attempt(number, attempt_start, self._clock(), OK))
            if reading.project is not None:
                data = reading.project(data)
            return self._done(reading, started, attempts, OK, None, data, pages)
        return self._done(reading, started, attempts, NOT_PROVEN, attempts[-1].code, None, 0)

    def _done(self, reading, started, attempts, outcome, code, data, pages):
        sanitized = sanitize({'outcome': outcome, 'code': code, 'response': data})
        return Read(reading=reading, region=self._clients.region(reading.client), started_at=started,
                    finished_at=self._clock(), attempts=attempts, outcome=outcome, code=code, pages=pages,
                    data=data, sanitized=sanitized, sha256=sanitized_sha256(sanitized))
