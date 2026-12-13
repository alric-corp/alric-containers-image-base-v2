"""The phase-1 real backend: the catalog against hosted ECR through boto3 (KI-11, phase 1).

This module replaces the phase-0 sketch of ``backend.py``. It is written and tested offline; it is
run only by the dispatch workflow, after the owner's detailed authorisation, the policy of the
single pipeline role and its read-back (ROTEIRO §7). Importing it loads no SDK (botocore is imported
by the client factory and at the first call), reads no credential, and constructing a
:class:`RealBackend` sends nothing.

What a run is bound to, and how each binding is checked (owner's lesson 8):

* **identity** — before any ECR request, :func:`verify_identity` calls ``sts:GetCallerIdentity``
  (which needs no permission) and compares the caller with the configuration: the account, and the
  ARN of the assumed-role session ``arn:aws:sts::<account>:assumed-role/<role name>/<session>``. A
  difference stops the run with no ECR request;
* **region and endpoint** — both clients are built by :func:`new_clients` with the configured region
  and are refused unless their endpoint is the regional one and their retries are
  ``total_max_attempts == 1`` (one HTTP request per call, never repeated);
* **registry** — every request carries ``registryId`` equal to the configured account, explicitly;
* **repositories** — every repository name the backend sends is
  ``<prefix><run token>-s<scenario>-r<n>``, under the configured test prefix, valid for the ECR name
  pattern and never a foundation name (:data:`FOUNDATION_NAMES`, :data:`FOUNDATION_STEMS`). A prefix
  under which a foundation repository fits is refused by :meth:`RealConfig.problems`, before any call.

The catalog is unchanged. It addresses the documentation's example account, ``us-east-1`` and its own
repository names; the backend maps them onto the configured account, region and test names and maps
the answers back, so a scenario reads the shape the model would give. A call to another account or
region, and every arrangement with no phase-1 API action (``controls.NOT_EXECUTED_IN_PHASE1``,
``set_image_status``, ``set_blob_availability``), raises :class:`NotExecutable` with no request. The
scenarios the catalog cannot run faithfully here are listed with their reasons in
:data:`PHASE1_NOT_EXECUTED`; the harness does not start them, and a :class:`NotExecutable` from any
other scenario is a harness error, never a silent skip.

Outcomes (``backend.ECROutcome``):

* a 2xx answer is :class:`~backend.Returned`, with ``ResponseMetadata`` removed and the names mapped back;
* an error answer is :class:`~backend.Raised` with the code and the HTTP status that botocore parsed;
* :class:`~backend.LostResponse` is never produced: its ``applied`` is a test affordance a real caller
  does not have. A connection error or a timeout raises :class:`Inconclusive`, and an answer that
  says nothing about the model (401, 403, 5xx, throttling, limits, KMS) is recorded as inconclusive;
* :class:`~backend.Unsupported` is never produced: it states the model's scope, not ECR's behaviour.

Every call and every inconclusive or not-executable event is recorded on the backend, so a scenario
that catches a broad ``Exception`` around an arrangement cannot hide one from the harness.

Evidence: only the masked report, which the dispatch workflow uploads as a GitHub Actions artifact
(:data:`EVIDENCE`); no AWS action is used for it, and no S3 client is ever created.

Cleanup (F5, ROTEIRO §7.3): the backend owns a ``controls.TeardownLedger`` whose hooks are
``BatchDeleteImage``/``DeleteRepository`` (``force=False``) and a re-read by
``DescribeImages``/``DescribeRepositories``.

**Ownership** (F1): a repository is recorded, and so ever deleted, only when this run's
``CreateRepository`` was *answered with a validated success*. The response must contain a repository
object with the requested name. Any returned registry ID, ARN or URI must match the bound request and
client region, before mapping the answer back to the catalog. Those identity fields are optional in
the API: their absence is not proof of an account or region; that binding also relies on the explicit
registryId, the checked regional client and the caller check. The API reference says the answer carries the
repository that was created and refuses an existing name, and the client never repeats a call, so a
success is a create by this call. The token in the name is not proof. This does not cover another writer
that creates the same name after the answer and before the delete (the run token only makes that
unlikely), and it says nothing about the content (``force=False`` guards that). A create with no answer
(timeout, closed connection, 5xx) is never recorded and never deleted, and the run stops. When the
request may have reached the service (anything but a failure while connecting, before any byte is sent)
the name is reported as a *possible leftover* and the cleanup is incomplete (exit 3). A repository that
already exists is never recorded: its creation fails, the run stops and the repository stays. An image is
recorded only in a repository this run created. Layers have no delete action in the API; they leave with
their repository, whose re-read is the last check. The hooks never raise, so every recorded resource is
re-read.

Reads (F2): ``DescribeRepositories`` needs ``repositoryNames`` and takes no ``nextToken``/``maxResults``
(without names the API lists the whole registry); every other read needs its ``repositoryName``. A read
outside that form is refused before the request. This is a guard of the backend, not of the role.

Not covered here: the 11 switchable hypotheses (``supports_hypothesis_switch`` is False, so the catalog
itself reports them NOT_EXECUTED); whether hosted ECR accepts the catalog's synthetic blobs and
descriptor sizes (CL-13 §11.2 calls the upload path LIKELY; the run itself decides); read-after-delete
consistency beyond the bounded re-read window; and any request made by another workflow with the same
role, which the trust does not distinguish.
"""
from __future__ import annotations

import dataclasses
import hashlib
import re
import time
from typing import Any, Callable, Optional

from . import controls, images
from .backend import ConformanceBackend, ECROutcome, Raised, Returned

# -- the operations and the matrix action that authorizes each ------------------------------------
# boto3 method -> the IAM action of controls.PHASE1_IAM_ACTIONS that authorizes the operation, by the
# AWS Service Authorization Reference (the AuthorizedActions of each operation, servicereference ecr.json).
# ListImageReferrers has no action of its own: the reference authorizes it by ecr:BatchGetImage (among
# others outside the matrix), so it maps to ecr:BatchGetImage (owner's decision (a), #9, 2026-11-04).
# The harness self-check proves every action here is in the matrix and every matrix action is used; no
# other ECR method is ever called (see RealBackend._call).
OPERATION_ACTIONS = {
    "create_repository": "ecr:CreateRepository",
    "describe_repositories": "ecr:DescribeRepositories",
    "describe_images": "ecr:DescribeImages",
    "batch_get_image": "ecr:BatchGetImage",
    "put_image": "ecr:PutImage",
    "initiate_layer_upload": "ecr:InitiateLayerUpload",
    "upload_layer_part": "ecr:UploadLayerPart",
    "complete_layer_upload": "ecr:CompleteLayerUpload",
    "batch_check_layer_availability": "ecr:BatchCheckLayerAvailability",
    "list_image_referrers": "ecr:BatchGetImage",
    "batch_delete_image": "ecr:BatchDeleteImage",
    "delete_repository": "ecr:DeleteRepository",
}
# The identity read. The STS API reference: "No permissions are required to perform this operation."
IDENTITY_ACTION = "sts:GetCallerIdentity"


def api_name(operation: str) -> str:
    """The API operation of a boto3 method: list_image_referrers -> ListImageReferrers."""
    return "".join(part.title() for part in operation.split("_"))

CONNECT_TIMEOUT_SECONDS = 10
READ_TIMEOUT_SECONDS = 30
RETRIES = {"total_max_attempts": 1, "mode": "standard"}

# -- configuration --------------------------------------------------------------------------------
ACCOUNT_PATTERN = re.compile(r"[0-9]{12}")
REGION_PATTERN = re.compile(r"[a-z]{2}-[a-z]+-[0-9]")  # the commercial partition only (arn:aws)
ROLE_ARN_PATTERN = re.compile(r"arn:aws:iam::([0-9]{12}):role/([A-Za-z0-9+=,.@_-]{1,64})")  # no path
SESSION_PATTERN = re.compile(r"[A-Za-z0-9+=,.@_-]{2,64}")  # RoleSessionName of AssumeRole*
RUN_TOKEN_PATTERN = re.compile(r"r[1-9][0-9]{0,19}-a[1-9][0-9]{0,3}")
# A prefix is a run of name components ending in a separator, so <prefix><run token> stays one name.
PREFIX_PATTERN = re.compile(r"[a-z0-9]+(?:(?:\.|_|__|-+|/)[a-z0-9]+)*(?:-|/)")
PREFIX_MAX = 120
# The repositoryName pattern and length of the ECR model in botocore 1.43.114.
REPOSITORY_NAME_PATTERN = re.compile(r"[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*(\/[a-z0-9]+((\.|_|__|-+)[a-z0-9]+)*)*")
REPOSITORY_NAME_LENGTH = (2, 256)

# The repositories of the foundation (CL-10, infra/dev): the 16 image-base-<artifact>, the conformance
# repository and the reserved absent name. A test prefix under which any of them fits is refused.
FOUNDATION_NAMES = ("distroless-v2-conformance", "distroless-v2-conformance-absent")
FOUNDATION_STEMS = ("image-base-",)

# The only evidence destination (addendum 6638966080 to the request of #9): the masked report, uploaded by
# the workflow as a GitHub Actions artifact. It needs no AWS action; nothing is written to S3.
EVIDENCE = "github-artifact"


@dataclasses.dataclass(frozen=True)
class RealConfig:
    """Everything a real run is bound to, from the dispatch configuration. Validated before any call."""

    account: str
    role_arn: str
    session_name: str
    region: str
    prefix: str
    run_token: str

    @property
    def role_name(self) -> str:
        match = ROLE_ARN_PATTERN.fullmatch(self.role_arn) if isinstance(self.role_arn, str) else None
        return match.group(2) if match else ""

    def problems(self) -> list:
        """Every rule this configuration breaks; empty when valid. Messages never repeat a value."""
        problems = []

        def text(name):
            value = getattr(self, name)
            if not isinstance(value, str) or not value:
                problems.append(f"{name} is missing")
                return None
            return value

        account = text("account")
        if account is not None and not ACCOUNT_PATTERN.fullmatch(account):
            problems.append("account is not 12 digits")
        role_arn = text("role_arn")
        if role_arn is not None:
            match = ROLE_ARN_PATTERN.fullmatch(role_arn)
            if match is None:
                problems.append("role_arn is not an IAM role ARN without a path")
            elif account is not None and match.group(1) != account:
                problems.append("role_arn is not in the configured account")
        session = text("session_name")
        if session is not None and not SESSION_PATTERN.fullmatch(session):
            problems.append("session_name is not a valid role session name")
        region = text("region")
        if region is not None and not REGION_PATTERN.fullmatch(region):
            problems.append("region is malformed")
        run_token = text("run_token")
        if run_token is not None and not RUN_TOKEN_PATTERN.fullmatch(run_token):
            problems.append("run_token is not r<run>-a<attempt>")
        prefix = text("prefix")
        if prefix is not None:
            problems.extend(prefix_problems(prefix))
        return problems


def prefix_problems(prefix: str) -> list:
    """Why a test prefix is refused: malformed, too long, or a prefix of a foundation repository."""
    problems = []
    if len(prefix) > PREFIX_MAX or not PREFIX_PATTERN.fullmatch(prefix):
        problems.append("prefix is malformed")
    for name in FOUNDATION_NAMES:
        if name.startswith(prefix):
            problems.append("a foundation repository fits under the prefix")
            break
    else:
        for stem in FOUNDATION_STEMS:
            # image-base-<artifact> fits under P when P is a prefix of the stem or extends it.
            if stem.startswith(prefix) or prefix.startswith(stem):
                problems.append("a foundation repository fits under the prefix")
                break
    return problems


def repository_name_problems(name: str, prefix: str) -> list:
    """Why a repository name is never sent: outside the prefix, invalid for ECR, or a foundation name."""
    problems = []
    if not isinstance(name, str) or not name.startswith(prefix):
        return ["the repository name is outside the test prefix"]
    low, high = REPOSITORY_NAME_LENGTH
    if not low <= len(name) <= high or not REPOSITORY_NAME_PATTERN.fullmatch(name):
        problems.append("the repository name is not valid for ECR")
    if name in FOUNDATION_NAMES or any(name.startswith(stem) for stem in FOUNDATION_STEMS):
        problems.append("the repository name is a foundation repository")
    return problems


# E-5, TE-3: the scenario whose repository is read back with BatchCheckLayerAvailability, and the pair it decides.
TE3_PAIR = "ecr:BatchCheckLayerAvailability@TE-3"
TE3_SCENARIO = "SC-M08"


# -- scenarios the real backend does not run --------------------------------------------------------
# Each is NOT_EXECUTED in phase 1, with the reason; none is ever counted as observed. The harness
# self-check proves every id exists in the catalog and covers controls.NOT_EXECUTED_IN_PHASE1.
PHASE1_NOT_EXECUTED = {
    "SC-M01": "reads in another region; a run is bound to the one configured region",
    "SC-M02": "compares an implicit with an explicit registryId; this backend always sends registryId",
    "SC-H-15": "shares SC-M02 (implicit registryId)",
    "SC-M03": "grant_account needs ecr:SetRepositoryPolicy (controls.WITHHELD_ACTIONS) and another "
              "account (controls.PENDING)",
    "SC-M05": "checks the name rules on bare names; the backend sends every name under the test prefix",
    "SC-M17": "predicts Unsupported, a statement about the model's scope, not about hosted ECR",
    "SC-M24": "set_image_status needs ecr:UpdateImageStorageClass (controls.WITHHELD_ACTIONS)",
    "SC-H-24": "shares SC-M24 (set_image_status)",
    "SC-M26": "set_image_status needs ecr:UpdateImageStorageClass (controls.WITHHELD_ACTIONS)",
    "SC-M36": "set_image_status needs ecr:UpdateImageStorageClass (controls.WITHHELD_ACTIONS)",
    "SC-M44": "set_blob_availability has no ECR API action",
    "SC-M49": "fail() injects a fault; deterministic faults do not exist against hosted ECR",
    "SC-FAULT": "fail() injects a fault; deterministic faults do not exist against hosted ECR",
}

# Error answers that say nothing about the model: the environment refused or failed the request.
INCONCLUSIVE_CODES = frozenset({
    "AccessDeniedException", "UnrecognizedClientException", "ExpiredTokenException",
    "InvalidSignatureException", "ThrottlingException", "ThrottledException", "TooManyRequestsException",
    "RequestLimitExceeded", "LimitExceededException", "ServerException", "ServiceUnavailableException",
    "KmsException",
})


def is_inconclusive_answer(code: Optional[str], status: Optional[int]) -> bool:
    return code in INCONCLUSIVE_CODES or status in (401, 403) or (isinstance(status, int) and status >= 500)


def _response_processing_failure(error: Exception, operation: str) -> bool:
    """Recognize built-in errors from the pinned SDK's response decoder, not their names alone.

    botocore 1.43.114 does not wrap malformed JSON structures/timestamps in ResponseParserError.
    Require the actual endpoint frame after receipt, for this operation, and the originating
    decoder code. For a native timestamp failure, also compare the value received by the JSON
    timestamp handler with the value passed into the native decoder. A converter that introduces
    a different value does not make that value remote input; a converter forwarding invalid
    input does not make it a program defect. JSON null returns from the parser before the endpoint
    fails to merge its result; that separate path is checked explicitly. No frames or values are logged.
    This deliberately depends on the pinned SDK internals; an SDK change needs these wire tests.
    It recognizes the pinned JSON timestamp path, not arbitrary converter behavior universally.
    """
    from botocore import endpoint, parsers, utils

    response_frame = None
    parsing = False
    origin = None
    timestamp_frame = None
    timestamp_decoder_frame = None
    timestamp_codes = (utils.parse_timestamp.__code__, utils._parse_timestamp_with_tzinfo.__code__)
    trace = error.__traceback__
    while trace is not None:
        frame = trace.tb_frame
        if frame.f_code is endpoint.Endpoint._do_get_response.__code__:
            model = frame.f_locals.get("operation_model")
            if model is not None and model.name == api_name(operation):
                response_frame = frame
        if frame.f_code is parsers.ResponseParser.parse.__code__:
            parsing = True
        if timestamp_frame is None and frame.f_globals is vars(parsers) \
                and frame.f_code is parsers.BaseJSONParser._handle_timestamp.__code__:
            timestamp_frame = frame
        if timestamp_frame is not None and timestamp_decoder_frame is None \
                and frame.f_globals is vars(utils) and frame.f_code in timestamp_codes:
            timestamp_decoder_frame = frame
        origin = frame
        trace = trace.tb_next
    if response_frame is None or not isinstance(response_frame.f_locals.get("response_dict"), dict):
        return False
    if origin is response_frame:
        # null is accepted by the JSON parser but cannot be updated by the endpoint. An exception
        # from a response event handler has its own originating frame and does not enter this path.
        parser = response_frame.f_locals.get("parser")
        parse = getattr(parser, "parse", None)
        return ("parsed_response" in response_frame.f_locals
                and response_frame.f_locals["parsed_response"] is None
                and getattr(parse, "__func__", None) is parsers.ResponseParser.parse)
    if not parsing or origin is None:
        return False
    if origin.f_globals is vars(utils) and origin.f_code in timestamp_codes:
        if timestamp_frame is None or timestamp_decoder_frame is None:
            return False
        missing = object()
        received = timestamp_frame.f_locals.get("value", missing)
        consumed = timestamp_decoder_frame.f_locals.get("value", missing)
        return (received is not missing and consumed is not missing
                and (received is consumed or (type(received) is type(consumed) and received == consumed)))
    return (origin.f_globals is vars(parsers)
            and origin.f_code in (parsers.BaseJSONParser._handle_structure.__code__,
                                  parsers.ResponseParser._handle_list.__code__,
                                  parsers.BaseJSONParser._do_error_parse.__code__))


# -- exceptions a scenario may see ------------------------------------------------------------------


class NotExecutable(RuntimeError):
    """The call has no phase-1 form (another account or region, an arrangement without API action)."""


class Inconclusive(RuntimeError):
    """The request had no usable answer: connection, parsing or confirmation failure. Never a LostResponse.

    ``may_have_reached`` is False only for a failure botocore raises while the connection is being
    established (ConnectTimeoutError, EndpointConnectionError): no byte of the request was sent. Any other
    failure (a read timeout, a closed connection) may have come after the service applied the request.
    """

    def __init__(self, message: str = "", *, may_have_reached: bool = True):
        super().__init__(message)
        self.may_have_reached = may_have_reached


class ArrangementRefused(RuntimeError):
    """An arrangement (create, upload) was answered with an error; ``code`` is the ECR error code."""

    def __init__(self, operation: str, code: Optional[str]):
        super().__init__(f"{operation} refused: {code}")
        self.operation, self.code = operation, code


class HarnessFault(RuntimeError):
    """The backend refused to send: a guard failed, or botocore failed outside the service."""


class RunStopped(RuntimeError):
    """The run must stop: a test repository already existed. Nothing more is sent but the cleanup."""


# -- masking (ROTEIRO §7.4) -------------------------------------------------------------------------
_ARN = re.compile(r"arn:aws[A-Za-z-]*:[^\s\"'<>\\]*")
_TWELVE_DIGITS = re.compile(r"(?<![0-9A-Za-z])[0-9]{12}(?![0-9A-Za-z])")
_PRODUCTION = re.compile(r"image-base-[a-z0-9._/-]*")
ACCOUNT_MASK = "************"


class Masker:
    """Removes from a text the account ID, ARNs, the role, the test names and production names.

    The order matters: test repository names first (they become their alias), then ARNs, then the
    configured account and any isolated 12-digit number, then the role and session names, then
    production repository names. :meth:`residue` names what would survive, for a fail-closed write.
    """

    def __init__(self, config: RealConfig):
        self._config = config
        self._names = {}  # real repository name -> alias

    def add_name(self, real: str, alias: str) -> None:
        self._names[real] = alias

    def __call__(self, text: str) -> str:
        for real in sorted(self._names, key=len, reverse=True):
            text = text.replace(real, self._names[real])
        text = _ARN.sub("arn:***", text)
        if self._config.account:
            text = text.replace(self._config.account, ACCOUNT_MASK)
        text = _TWELVE_DIGITS.sub(ACCOUNT_MASK, text)
        for value, mask in ((self._config.role_name, "<role>"), (self._config.session_name, "<session>")):
            if value:
                text = text.replace(value, mask)
        if self._config.prefix:
            text = text.replace(self._config.prefix + self._config.run_token, "<test-prefix>")
        return _PRODUCTION.sub("<production-repository>", text)

    def residue(self, text: str) -> list:
        """The sensitive values still present in ``text``: empty when it may be written."""
        found = []
        values = {"account": self._config.account, "role": self._config.role_name,
                  "role ARN": self._config.role_arn, "session": self._config.session_name}
        for label, value in values.items():
            if value and value in text:
                found.append(label)
        if _ARN.search(text):
            found.append("an ARN")
        if _TWELVE_DIGITS.search(text):
            found.append("a 12-digit number")
        if any(real in text for real in self._names):
            found.append("a test repository name")
        if _PRODUCTION.search(text):
            found.append("a production repository name")
        return found


# -- blob bytes ------------------------------------------------------------------------------------


class BlobPreimages:
    """The bytes of the catalog's synthetic blobs, recorded as the catalog derives their digests.

    ``images._blob(label)`` is ``sha256("ki11-model-conformance-blob:" + label)``; only the digest
    reaches ``seed_blobs``. While :meth:`recording` is active, every derivation (by ``images`` and by
    the scenarios, which call ``images._blob`` through the module) records its bytes, and a derivation
    whose digest is not the sha256 of those bytes is not recorded. A digest without recorded bytes is
    a harness error at upload, never an upload of other bytes.
    """

    SEED = "ki11-model-conformance-blob:"

    def __init__(self):
        self._bytes = {}

    def get(self, digest: str) -> Optional[bytes]:
        return self._bytes.get(digest)

    def __len__(self) -> int:
        return len(self._bytes)

    def recording(self):
        preimages = self

        class _Recording:
            def __enter__(self):
                self._original = images._blob

                def recorded(label):
                    digest = self._original(label)
                    data = (BlobPreimages.SEED + label).encode("utf-8")
                    if digest == "sha256:" + hashlib.sha256(data).hexdigest():
                        preimages._bytes[digest] = data
                    return digest

                images._blob = recorded
                images.build_images()  # the shared image set's blobs, deterministic
                return preimages

            def __exit__(self, *exc):
                images._blob = self._original
                return False

        return _Recording()


# -- clients and identity --------------------------------------------------------------------------


def client_config(region: str):
    """The only Config of both clients: one request per call, regional endpoints, bounded waits."""
    from botocore.config import Config
    return Config(region_name=region, retries=dict(RETRIES), connect_timeout=CONNECT_TIMEOUT_SECONDS,
                  read_timeout=READ_TIMEOUT_SECONDS, ignore_configured_endpoint_urls=True,
                  use_fips_endpoint=False, use_dualstack_endpoint=False)


def endpoints(region: str) -> dict:
    return {"ecr": f"https://api.ecr.{region}.amazonaws.com", "sts": f"https://sts.{region}.amazonaws.com"}


def client_problems(client, service: str, region: str) -> list:
    """Every rule the client breaks; reads only its declared state (no request)."""
    meta = getattr(client, "meta", None)
    problems = []
    if getattr(getattr(meta, "service_model", None), "service_name", None) != service:
        problems.append(f"the {service} client is for another service")
    if getattr(meta, "region_name", None) != region:
        problems.append(f"the {service} client is in another region")
    if getattr(meta, "endpoint_url", None) != endpoints(region)[service]:
        problems.append(f"the {service} client endpoint is not the regional endpoint")
    retries = getattr(getattr(meta, "config", None), "retries", None)
    if not isinstance(retries, dict) or type(retries.get("total_max_attempts")) is not int \
            or retries.get("total_max_attempts") != 1 or retries.get("mode") != "standard":
        problems.append(f"the {service} client may retry")
    return problems


def new_clients(session, config: RealConfig):
    """The ECR and STS clients of a run, from an injected boto3 session; creating them sends nothing."""
    import boto3
    if not isinstance(session, boto3.session.Session):
        raise TypeError("new_clients needs a boto3.session.Session")
    ecr = session.client("ecr", region_name=config.region, config=client_config(config.region))
    sts = session.client("sts", region_name=config.region, config=client_config(config.region))
    problems = client_problems(ecr, "ecr", config.region) + client_problems(sts, "sts", config.region)
    if problems:
        raise HarnessFault("; ".join(problems))
    return ecr, sts


def verify_identity(sts, config: RealConfig) -> list:
    """Compare the caller with the configuration (one GetCallerIdentity); empty when it is the one.

    The expected caller is the assumed-role session ``arn:aws:sts::<account>:assumed-role/<role>/
    <session>``, the ARN form of a session of an assumed role. The messages never repeat a value.
    """
    from botocore.exceptions import BotoCoreError, ClientError
    try:
        answer = sts.get_caller_identity()
    except ClientError as error:
        return [f"GetCallerIdentity was refused: {error.response.get('Error', {}).get('Code')}"]
    except BotoCoreError as error:
        return [f"GetCallerIdentity did not answer: {type(error).__name__}"]
    problems = []
    if answer.get("ResponseMetadata", {}).get("RetryAttempts") != 0:
        problems.append("GetCallerIdentity was retried")
    if answer.get("Account") != config.account:
        problems.append("the caller account is not the configured account")
    expected = f"arn:aws:sts::{config.account}:assumed-role/{config.role_name}/{config.session_name}"
    if answer.get("Arn") != expected:
        problems.append("the caller is not the configured role session")
    return problems


# -- the backend -----------------------------------------------------------------------------------


@dataclasses.dataclass
class Event:
    kind: str     # "not_executable", "inconclusive", "harness_error", "stop", "cleanup"
    reason: str


class RealBackend(ConformanceBackend):
    """The catalog's operations on hosted ECR, for ONE scenario (fresh test names per scenario)."""

    name = "real-ecr"

    def __init__(self, *, ecr, config: RealConfig, ordinal: int, catalog_account: str, catalog_region: str,
                 preimages: BlobPreimages, masker: Masker, sleep: Callable[[float], None] = time.sleep,
                 clock: Callable[[], float] = time.time, reread_delays: tuple = (0, 2, 5, 10)):
        if config.problems():
            raise HarnessFault("the configuration is not valid")
        self._ecr, self.config, self.ordinal = ecr, config, ordinal
        self._catalog_account, self._catalog_region = catalog_account, catalog_region
        self._preimages, self._masker = preimages, masker
        self._sleep, self._clock, self._reread_delays = sleep, clock, tuple(reread_delays)
        self._aliases = {}          # catalog name -> alias
        self._catalog_of = {}       # real name -> catalog name
        self._created = set()       # real names this backend created
        self._recorded_images = set()
        self.events = []
        self.calls = []
        self.stopped = False
        self.stop_reason = ""
        self.possible_leftovers = []  # {"repository": alias, "reason": text}: a create that may have worked
        self.ledger = controls.TeardownLedger(delete=self._delete, exists=self._exists)

    # -- events ------------------------------------------------------------------------------------

    def _event(self, kind: str, reason: str) -> None:
        self.events.append(Event(kind, self._masker(reason)))

    def _not_executable(self, reason: str):
        self._event("not_executable", reason)
        return NotExecutable(reason)

    def _fault(self, reason: str):
        self._event("harness_error", reason)
        return HarnessFault(reason)

    # -- binding -----------------------------------------------------------------------------------

    def _real_name(self, catalog_name: Any) -> str:
        if not isinstance(catalog_name, str) or not catalog_name:
            raise self._fault("a repository name is not a non-empty string")
        alias = self._aliases.get(catalog_name)
        if alias is None:
            alias = self._aliases[catalog_name] = f"r{len(self._aliases) + 1:02d}"
        real = f"{self.config.prefix}{self.config.run_token}-s{self.ordinal:02d}-{alias}"
        problems = repository_name_problems(real, self.config.prefix)
        if problems:
            raise self._fault("; ".join(problems))
        self._catalog_of[real] = catalog_name
        self._masker.add_name(real, f"<s{self.ordinal:02d}-{alias}>")
        return real

    def _bind(self, account: str, region: str, params: dict, *, write: bool) -> dict:
        """Catalog addressing -> the configured account, region and test names; refuse anything else."""
        if self.stopped:
            raise RunStopped("the run is stopped")
        if account != self._catalog_account:
            raise self._not_executable("a call as another account")
        if region != self._catalog_region:
            raise self._not_executable("a call in another region")
        bound = dict(params)
        if "registryId" in bound and bound["registryId"] != self._catalog_account:
            raise self._not_executable("a registryId of another account")
        bound["registryId"] = self.config.account
        if "repositoryName" in bound:
            bound["repositoryName"] = self._real_name(bound["repositoryName"])
        if "repositoryNames" in bound:
            names = bound["repositoryNames"]
            if not isinstance(names, (list, tuple)):
                raise self._fault("repositoryNames is not a list")
            bound["repositoryNames"] = [self._real_name(name) for name in names]
        if write and bound.get("repositoryName") not in self._created:
            raise self._fault("a write to a repository this run did not create")
        return bound

    def _back(self, value):
        """Map an answer back to the catalog's addressing (account and repository names)."""
        if isinstance(value, dict):
            return {key: self._back(item) for key, item in value.items()}
        if isinstance(value, list):
            return [self._back(item) for item in value]
        if isinstance(value, str):
            for real in sorted(self._catalog_of, key=len, reverse=True):
                value = value.replace(real, self._catalog_of[real])
            # The account only where an answer carries it: a whole registryId, an ARN, a registry URI.
            # A digest or a manifest that happens to contain the same 12 digits is left as it is.
            account, catalog = self.config.account, self._catalog_account
            if value == account:
                return catalog
            return value.replace(f":{account}:", f":{catalog}:").replace(f"{account}.dkr.ecr.", f"{catalog}.dkr.ecr.")
        return value

    # -- the one way a request leaves --------------------------------------------------------------

    def _call(self, operation: str, params: dict, *, cleanup: bool = False) -> ECROutcome:
        from botocore.exceptions import (ClientError, ConnectionError as BotoConnectionError,
                                         ConnectTimeoutError, EndpointConnectionError, HTTPClientError,
                                         NoCredentialsError, ParamValidationError, PartialCredentialsError)
        from botocore.parsers import ResponseParserError
        if operation not in OPERATION_ACTIONS:
            raise self._fault("an operation outside the phase-1 matrix")
        if self.stopped and not cleanup:
            raise RunStopped("the run is stopped")
        name = api_name(operation)
        record = {"operation": name, "action": OPERATION_ACTIONS[operation], "repository": self._alias_of(params),
                  "started": self._clock()}
        self.calls.append(record)
        try:
            answer = getattr(self._ecr, operation)(**params)
        except ClientError as error:
            code = error.response.get("Error", {}).get("Code")
            status = error.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
            record.update(ended=self._clock(), outcome="Raised", code=code, status=status)
            self._check_retries(error.response, record)
            if is_inconclusive_answer(code, status):
                self._event("inconclusive", f"{name} answered {code} ({status})")
            return Raised(code, status)
        except (BotoConnectionError, HTTPClientError) as error:
            record.update(ended=self._clock(), outcome="no answer", code=type(error).__name__)
            self._event("inconclusive", f"{name} had no answer: {type(error).__name__}")
            raise Inconclusive(f"{operation}: {type(error).__name__}",
                               may_have_reached=not isinstance(error, (ConnectTimeoutError, EndpointConnectionError))
                               ) from None
        except (UnicodeDecodeError, ResponseParserError) as error:
            # SDK response-decoding exceptions with an explicit type.
            record.update(ended=self._clock(), outcome="unusable answer", code=type(error).__name__)
            self._event("inconclusive", f"{name} could not decode its answer: {type(error).__name__}")
            raise Inconclusive(f"{operation}: {type(error).__name__}") from None
        except (ValueError, AttributeError, TypeError, RuntimeError) as error:
            if not _response_processing_failure(error, operation):
                raise
            record.update(ended=self._clock(), outcome="unusable answer", code=type(error).__name__)
            self._event("inconclusive", f"{name} could not decode its answer: {type(error).__name__}")
            raise Inconclusive(f"{operation}: {type(error).__name__}") from None
        except (ParamValidationError, NoCredentialsError, PartialCredentialsError) as error:
            record.update(ended=self._clock(), outcome="not sent", code=type(error).__name__)
            raise self._fault(f"{name} was refused before sending: {type(error).__name__}") from None
        if operation == "create_repository":
            if isinstance(answer, dict) and isinstance(answer.get("ResponseMetadata"), dict):
                self._check_retries(answer, record)  # Preserve a retry violation as a harness error.
            if not self._creation_confirmed(answer, params):
                record.update(ended=self._clock(), outcome="unusable answer", code="UnconfirmedCreation")
                self._event("inconclusive", "CreateRepository returned no matching creation confirmation")
                raise Inconclusive("CreateRepository returned no matching creation confirmation")
        record.update(ended=self._clock(), outcome="Returned", status=answer.get("ResponseMetadata", {})
                      .get("HTTPStatusCode"))
        if operation != "create_repository":
            self._check_retries(answer, record)
        answer = {key: value for key, value in answer.items() if key != "ResponseMetadata"}
        return Returned(self._back(answer))

    def _creation_confirmed(self, answer: Any, params: dict) -> bool:
        """Validate identity before alias translation, without using a read to recover ownership.

        The API marks the Repository members optional. A matching name is the minimum confirmation
        this harness requires; any additional identity the service supplies must agree. The region
        otherwise comes from the checked client, not from an invented region field in the response.
        """
        if not isinstance(answer, dict):
            return False
        metadata, repository = answer.get("ResponseMetadata"), answer.get("repository")
        if not isinstance(metadata, dict) or type(metadata.get("HTTPStatusCode")) is not int \
                or metadata["HTTPStatusCode"] != 200 or type(metadata.get("RetryAttempts")) is not int \
                or metadata["RetryAttempts"] != 0:
            return False
        if not isinstance(repository, dict) or repository.get("repositoryName") != params["repositoryName"]:
            return False
        name, account, region = params["repositoryName"], params["registryId"], self.config.region
        identities = {"registryId": account,
                      "repositoryArn": f"arn:aws:ecr:{region}:{account}:repository/{name}",
                      "repositoryUri": f"{account}.dkr.ecr.{region}.amazonaws.com/{name}"}
        return all(key not in repository or repository[key] == expected for key, expected in identities.items())

    def _check_retries(self, answer: dict, record: dict) -> None:
        attempts = answer.get("ResponseMetadata", {}).get("RetryAttempts")
        record["retry_attempts"] = attempts
        if attempts != 0:
            self._event("harness_error", f"{record['operation']} reported RetryAttempts={attempts}")

    def _alias_of(self, params: dict) -> Optional[str]:
        name = params.get("repositoryName")
        if isinstance(name, str) and name in self._catalog_of:
            return f"s{self.ordinal:02d}-{self._aliases[self._catalog_of[name]]}"
        return None

    def _scope(self, operation: str, params: dict) -> None:
        """Refuse, before any request, a read that is not bound to named test repositories (F2).

        The ECR API lists every repository of the registry when ``repositoryNames`` is absent and pages
        with ``nextToken``/``maxResults`` (documented as not combinable with names); every other read
        needs its ``repositoryName``. Mechanism: this check on the public method; it does not cover what
        the role's policy allows, which is a separate control.
        """
        if operation == "describe_repositories":
            names = params.get("repositoryNames")
            if not isinstance(names, (list, tuple)) or not names:
                raise self._fault("DescribeRepositories needs repositoryNames with at least one name")
            for key in ("nextToken", "maxResults"):
                if key in params:
                    raise self._fault(f"DescribeRepositories with {key} lists beyond the named repositories")
        elif not isinstance(params.get("repositoryName"), str) or not params["repositoryName"]:
            raise self._fault(f"{api_name(operation)} needs a repositoryName")

    def _read(self, operation: str, account: str, region: str, params: dict) -> ECROutcome:
        self._scope(operation, params)
        return self._call(operation, self._bind(account, region, params, write=False))

    # -- the six modelled operations ---------------------------------------------------------------

    def describe_repositories(self, account, region, **params):
        return self._read("describe_repositories", account, region, params)

    def describe_images(self, account, region, **params):
        return self._read("describe_images", account, region, params)

    def batch_get_image(self, account, region, **params):
        return self._read("batch_get_image", account, region, params)

    def list_image_referrers(self, account, region, **params):
        return self._read("list_image_referrers", account, region, params)

    def batch_check_layer_availability(self, account, region, **params):
        return self._read("batch_check_layer_availability", account, region, params)

    def layer_probe(self, account, region, repository_name, digest) -> dict:
        """E-5, TE-3: read one seeded layer back, for the receipt only.

        The result is a record of its own and never part of the scenario's verdict: the events this call
        raises (an answer that does not conclude, a retry, a guard) are removed from the scenario's events
        and described here, so a 403 or an error on this read cannot change the M/H result of the scenario
        that carries it. The pair counts (``OBSERVED``) only for an HTTP status of exactly 200 that reports
        ``digest`` AVAILABLE with no failure; ``DIVERGES`` for any other answer that concluded;
        ``INCONCLUSIVE`` for one that did not; ``NOT_OBSERVED`` when it was not made.
        """
        result = {"pair": TE3_PAIR, "layer_digest": digest, "result": "NOT_OBSERVED", "status": None,
                  "availability": None, "failures": None, "reason": ""}
        if self.stopped:
            result["reason"] = "the run is stopped"
            return result
        events_mark, calls_mark = len(self.events), len(self.calls)
        outcome, kinds = None, []
        try:
            outcome = self.batch_check_layer_availability(account, region, repositoryName=repository_name,
                                                          layerDigests=[digest])
        except (Inconclusive, HarnessFault, RunStopped) as error:
            result.update(result="INCONCLUSIVE", reason=type(error).__name__)
        finally:
            # also when something unforeseen escapes: no event of this read may reach the scenario's own
            kinds = [event.kind for event in self.events[events_mark:]]
            del self.events[events_mark:]
        call = self.calls[calls_mark] if len(self.calls) > calls_mark else {}
        result["status"] = call.get("status")
        if outcome is None:
            return result
        if kinds:
            result.update(result="INCONCLUSIVE", reason="the call raised: " + ", ".join(kinds))
        elif isinstance(outcome, Raised):
            result.update(result="DIVERGES", reason=f"the read answered {outcome.code} ({outcome.status})")
        elif isinstance(outcome, Returned):
            layers, failures = outcome.response.get("layers"), outcome.response.get("failures")
            entry = layers[0] if isinstance(layers, list) and len(layers) == 1 and isinstance(layers[0], dict) else {}
            result.update(availability=entry.get("layerAvailability"),
                          failures=len(failures) if isinstance(failures, list) else None)
            if result["status"] != 200:
                result.update(result="DIVERGES", reason=f"the status is {result['status']}, not exactly 200")
            elif not failures and entry.get("layerDigest") == digest and entry.get("layerAvailability") == "AVAILABLE":
                result.update(result="OBSERVED")
            else:
                result.update(result="DIVERGES", reason="the answer is not exactly the layer AVAILABLE, no failure")
        else:
            result.update(result="INCONCLUSIVE", reason=type(outcome).__name__)
        return result

    def put_image(self, account, region, **params):
        bound = self._bind(account, region, params, write=True)
        manifest = bound.get("imageManifest")
        if not isinstance(manifest, str):
            raise self._fault("imageManifest is not a string")
        digest = "sha256:" + hashlib.sha256(manifest.encode("utf-8")).hexdigest()
        reference = f"{bound['repositoryName']}@{digest}"
        if reference not in self._recorded_images:  # recorded before the request: a lost answer
            self._recorded_images.add(reference)     # may still have stored the image
            self.ledger.record("image", reference)
        return self._call("put_image", bound)

    # -- arrangement -------------------------------------------------------------------------------

    def create_repository(self, account, region, name, *, mutability="MUTABLE", exclusion_filters=()):
        bound = self._bind(account, region, {"repositoryName": name}, write=False)
        real = bound["repositoryName"]
        # No tags: the Service Authorization Reference lists ecr:TagResource for CreateRepository, and
        # that action is not in the matrix.
        bound["imageTagMutability"] = mutability
        if exclusion_filters:
            bound["imageTagMutabilityExclusionFilters"] = [
                {"filterType": "WILDCARD", "filter": item} for item in exclusion_filters]
        answered, call_count = False, len(self.calls)
        try:
            outcome = self._call("create_repository", bound)
            answered = True
        except Inconclusive as error:
            # No answer proves nothing about who created the name: never recorded, never deleted (F1).
            self._unconfirmed(real, "CreateRepository had no answer", error.may_have_reached)
            raise
        finally:
            # Preserve unexpected exceptions as program/harness errors. Still do not report cleanup
            # complete when the attempted creation has no confirmation or proven pre-send refusal.
            if not answered and not self.stopped and len(self.calls) > call_count \
                    and self.calls[-1].get("outcome") != "not sent":
                self.calls[-1].setdefault("ended", self._clock())
                self.calls[-1].setdefault("outcome", "no confirmation")
                self._unconfirmed(real, "CreateRepository failed before confirmation", True)
        if isinstance(outcome, Returned):
            # The success answer is the proof that this call created the repository (see the docstring).
            self._created.add(real)
            self.ledger.record("repository", real)
            return None
        if outcome.code == "RepositoryAlreadyExistsException":
            self.stopped, self.stop_reason = True, "a test repository already existed"
            self._event("stop", "a test repository already existed; it is left as it was")
        elif (isinstance(outcome.status, int) and outcome.status >= 500) or outcome.code in ("ServerException", "ServiceUnavailableException"):
            # A server failure does not say whether the create was applied.
            self._unconfirmed(real, f"CreateRepository answered {outcome.code}", True)
        raise ArrangementRefused("CreateRepository", outcome.code)

    def _unconfirmed(self, real: str, reason: str, may_have_reached: bool) -> None:
        """A create without a success answer: stop the run; report the name if the create may have worked."""
        self.stopped, self.stop_reason = True, "a repository creation was not confirmed"
        if may_have_reached:
            self.possible_leftovers.append({"repository": self._alias_of({"repositoryName": real}),
                                            "reason": self._masker(reason)})

    def seed_blobs(self, account, region, repository_name, *digests):
        bound = self._bind(account, region, {"repositoryName": repository_name}, write=True)
        target = {"registryId": bound["registryId"], "repositoryName": bound["repositoryName"]}
        for digest in digests:
            data = self._preimages.get(digest)
            if data is None:
                raise self._fault("a blob digest without recorded bytes")
            started = self._call("initiate_layer_upload", dict(target))
            if not isinstance(started, Returned):
                raise self._refused("InitiateLayerUpload", started)
            upload_id = started.response.get("uploadId")
            part = self._call("upload_layer_part", dict(target, uploadId=upload_id, partFirstByte=0,
                                                         partLastByte=len(data) - 1, layerPartBlob=data))
            if not isinstance(part, Returned):
                raise self._refused("UploadLayerPart", part)
            done = self._call("complete_layer_upload", dict(target, uploadId=upload_id, layerDigests=[digest]))
            if isinstance(done, Raised) and done.code == "LayerAlreadyExistsException":
                continue
            if not isinstance(done, Returned):
                raise self._refused("CompleteLayerUpload", done)
            if done.response.get("layerDigest") != digest:
                raise self._fault("CompleteLayerUpload answered another layer digest")

    def _refused(self, operation: str, outcome: ECROutcome) -> ArrangementRefused:
        code = outcome.code if isinstance(outcome, Raised) else None
        self._event("inconclusive", f"the arrangement {operation} was refused: {code}")
        return ArrangementRefused(operation, code)

    def grant_account(self, account, region, repository_name, grantee):
        raise self._not_executable("grant_account (ecr:SetRepositoryPolicy is withheld)")

    def set_blob_availability(self, account, region, repository_name, digest, availability):
        raise self._not_executable("set_blob_availability (no ECR API action)")

    def set_image_status(self, account, region, repository_name, digest, status):
        raise self._not_executable("set_image_status (ecr:UpdateImageStorageClass is withheld)")

    def fail(self, account, region, operation, *, code=None, lost=None, after=False, times=1, when=None):
        raise self._not_executable("fail (no fault injection against hosted ECR)")

    def fail_item(self, account, region, operation, failure_code, *, reason="injected", times=1, when=None):
        raise self._not_executable("fail_item (no fault injection against hosted ECR)")

    def supports_hypothesis_switch(self, field: str) -> bool:
        return False

    # -- cleanup hooks (controls.TeardownLedger) ---------------------------------------------------

    def _owned(self, kind: str, ref: str) -> Optional[dict]:
        """The request target of a recorded resource, or None if it is not this backend's."""
        repository = ref.split("@", 1)[0] if kind == "image" else ref
        if repository not in self._created and kind == "repository":
            return None
        if kind == "image" and ref not in self._recorded_images:
            return None
        if repository_name_problems(repository, self.config.prefix):
            return None
        return {"registryId": self.config.account, "repositoryName": repository}

    def _delete(self, kind: str, ref: str) -> None:
        target = self._owned(kind, ref)
        if target is None:
            self._event("cleanup", f"refused to delete a {kind} this run did not record")
            return
        try:
            if kind == "image":
                outcome = self._call("batch_delete_image", dict(target, imageIds=[
                    {"imageDigest": ref.split("@", 1)[1]}]), cleanup=True)
            else:
                outcome = self._call("delete_repository", dict(target, force=False), cleanup=True)
        except Exception as error:  # noqa: BLE001 - a hook never raises: the re-read decides
            self._event("cleanup", f"the delete of a {kind} had no answer: {type(error).__name__}")
            return
        if isinstance(outcome, Raised) and outcome.code != "RepositoryNotFoundException":
            self._event("cleanup", f"the delete of a {kind} answered {outcome.code}")

    def _exists(self, kind: str, ref: str) -> Optional[bool]:
        """Re-read until absent, within the window; True if seen present, None if never determined."""
        target = self._owned(kind, ref)
        if target is None:
            return None
        seen_present = False
        for delay in self._reread_delays:
            if delay:
                self._sleep(delay)
            try:
                if kind == "image":
                    outcome = self._call("describe_images", dict(target, imageIds=[
                        {"imageDigest": ref.split("@", 1)[1]}]), cleanup=True)
                else:
                    outcome = self._call("describe_repositories", {"registryId": target["registryId"],
                                                                   "repositoryNames": [target["repositoryName"]]},
                                         cleanup=True)
            except Exception:  # noqa: BLE001 - a read without answer is indeterminate, never absent
                continue
            if isinstance(outcome, Raised) and outcome.code in ("RepositoryNotFoundException",
                                                                "ImageNotFoundException"):
                return False
            if isinstance(outcome, Returned):
                listed = outcome.response.get("imageDetails" if kind == "image" else "repositories")
                if listed == []:
                    return False
                if listed:
                    seen_present = True
        return True if seen_present else None
